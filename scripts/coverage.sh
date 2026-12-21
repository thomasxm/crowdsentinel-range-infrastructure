#!/usr/bin/env bash
# Detection-coverage loop (Phase A, Initiative 1): compile SigmaHQ rules -> run
# against the live range Elasticsearch -> score technique coverage -> emit an
# ATT&CK Navigator layer. Operator-side, no AWS spend.
#
# Defaults target the range ES over the SSM tunnel (https://localhost:19200, the
# same endpoint the README's "verify ingestion" step uses). Override ES_URL to
# point at any ES (e.g. a local docker ES on http://localhost:9200 for dev).
#
# Env overrides:
#   ES_URL    (default https://localhost:19200)   ES_USER (default elastic)
#   ES_PASS   (default: scripts/range.sh espw when targeting the range tunnel)
#   INDICES   (default winlogbeat-*)
#   HOST      (windows|linux; default derived from INDICES) — selects the Sigma
#             rules subtree + pipeline AND the scenario run-set host
#   SIGMA_DIR / PIPELINE  (default derived from HOST; REQUIRED for linux)
#   SIGMA_REF / SIGMA_TIER  (see fetch_sigma_rules.sh)
#   TECHNIQUES (comma list) — overrides deriving the run-set from scenarios/
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ES_URL="${ES_URL:-https://localhost:19200}"
ES_USER="${ES_USER:-elastic}"
INDICES="${INDICES:-winlogbeat-*}"
OUT_DIR="${OUT_DIR:-$ROOT/.coverage-report}"
# Auto-batch the ES query phase (chunks of N rules) so the full ruleset completes on the
# small/flaky range node instead of one marathon. BATCH_SIZE=0 disables batching.
BATCH_SIZE="${BATCH_SIZE:-100}"
mkdir -p "$OUT_DIR"

# Capture explicit overrides BEFORE applying host-based defaults.
PIPELINE_IN="${PIPELINE:-}"
SIGMA_DIR_IN="${SIGMA_DIR:-}"

# Derive the target host from $HOST or the measured indices. This drives BOTH the
# Sigma rules subtree/pipeline AND the scenario run-set, so we never score one
# host's telemetry with the other host's rules (review P2).
COV_HOST="${HOST:-}"
if [ -z "$COV_HOST" ]; then
  case "$INDICES" in
    winlogbeat*) COV_HOST="windows" ;;
    auditbeat*|filebeat*) COV_HOST="linux" ;;
  esac
fi

# Baseline/rebased-corpus scope. `ingest-datasets REBASE_WINDOW=N` spreads the
# securitydatasets-* corpus BACK across N days, so its telemetry sits in the rebase
# window — NOT the live attack window. Scoring it against the attack manifest would
# search the burst and report false misses (adversarial review finding #1: data and
# query windows must move together). Detect this scope and use the rebase window that
# the ingester recorded in .runs/baseline-datasets.json.
IS_BASELINE="${BASELINE:-0}"
case "$INDICES" in securitydatasets*) IS_BASELINE=1 ;; esac
# securitydatasets is Windows-shaped telemetry (winlog.*) — score it with Windows rules.
[ "$IS_BASELINE" = 1 ] && [ -z "${HOST:-}" ] && COV_HOST="windows"

# Fetch the pinned Sigma ruleset (idempotent) — ONLY when the operator has NOT
# supplied SIGMA_DIR. Skipping the download lets custom/local/offline rule dirs (and
# explicit Linux rules) work without network or the pinned release (review P3).
SIGMA_BASE=""
if [ -z "$SIGMA_DIR_IN" ]; then
  SIGMA_BASE="$(scripts/fetch_sigma_rules.sh)"
fi

# Select the rules subtree + pipeline by host (explicit SIGMA_DIR/PIPELINE win).
case "$COV_HOST" in
  windows | "")
    SIGMA_DIR="${SIGMA_DIR_IN:-$SIGMA_BASE/rules/windows}"
    PIPELINE="${PIPELINE_IN:-ecs_windows}"
    ;;
  linux)
    # No shipped pySigma pipeline maps auditbeat/auditd fields onto Sigma's Linux
    # logsource, so scoring Linux indices with the Windows rules/pipeline would
    # report FALSE misses. Refuse unless the operator supplies BOTH explicitly.
    if [ -z "$SIGMA_DIR_IN" ] || [ -z "$PIPELINE_IN" ]; then
      cat >&2 <<EOF
ERROR: Linux coverage (INDICES=$INDICES) needs an explicit SIGMA_DIR and PIPELINE.
  The shipped pipelines (ecs_windows / ecs_windows_old / ecs_zeek_beats) do not map
  auditbeat/auditd fields, so the Windows rules would report false misses on Linux
  telemetry. Target winlogbeat-* for now, or pass both explicitly, e.g.:
      SIGMA_DIR=${SIGMA_DIR_IN:-/path/to/sigma/rules/linux} PIPELINE=ecs_zeek_beats INDICES=$INDICES make coverage
  (A first-class auditbeat pipeline is a tracked Phase A follow-up.)
EOF
      exit 2
    fi
    SIGMA_DIR="$SIGMA_DIR_IN"
    PIPELINE="$PIPELINE_IN"
    ;;
  *)
    echo "ERROR: unknown HOST='$COV_HOST' (expected windows|linux)" >&2
    exit 2
    ;;
esac

# Resolve range ES password only when we're actually pointing at the range tunnel.
INSECURE_FLAG=""
AUTH_ARGS=()
if [ -z "${ES_PASS:-}" ] && printf '%s' "$ES_URL" | grep -q '19200'; then
  echo "resolving range ES password via scripts/range.sh espw ..." >&2
  ES_PASS="$(./scripts/range.sh espw)"
fi
case "$ES_URL" in
  https://*) INSECURE_FLAG="--insecure" ;;  # range ES uses a self-signed CA
esac
if [ -n "${ES_PASS:-}" ]; then
  AUTH_ARGS=(--es-user "$ES_USER" --es-pass "$ES_PASS")
fi

# --- Run scope (adversarial review: scope coverage to the ACTUAL attack run) ---
# `make attack*` writes .runs/attack-<host>.json with the run window + executed techniques.
# Read it so coverage searches only THIS run's time window — otherwise a prior attack's
# telemetry in the same range could falsely mark a technique detected. Explicit
# TECHNIQUES / SINCE / UNTIL env vars override the manifest.
# Baseline scope reads the rebase window (since/until); attack scope reads the run
# window (start/end). Explicit RUN_MANIFEST always wins.
if [ -n "${RUN_MANIFEST:-}" ]; then
  :
elif [ "$IS_BASELINE" = 1 ]; then
  RUN_MANIFEST="$ROOT/.runs/baseline-datasets.json"
else
  RUN_MANIFEST="$ROOT/.runs/attack-${COV_HOST:-windows}.json"
  # If a DWELL run backdated this attack's events across weeks, dwell-<slug>.json carries the
  # widened since/until window (+ the same techniques). Prefer the NEWEST dwell manifest when it
  # is newer than the burst-window attack manifest, so the DWELL-moved TTPs aren't reported as
  # false misses. (Glob loop, not `ls`, to stay SC2012-clean.)
  newest_dwell=""
  for f in "$ROOT"/.runs/dwell-*.json; do
    [ -f "$f" ] || continue
    # Only a dwell manifest for THIS coverage host may replace the attack manifest. Otherwise a
    # newer Linux dwell would hijack Windows coverage — scoring Linux techniques + its widened
    # window against winlogbeat-* and reporting nonsense.
    dhost="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("host",""))' "$f" 2>/dev/null)"
    [ "$dhost" = "${COV_HOST:-windows}" ] || continue
    if [ -z "$newest_dwell" ] || [ "$f" -nt "$newest_dwell" ]; then newest_dwell="$f"; fi
  done
  if [ -n "$newest_dwell" ] && [ "$newest_dwell" -nt "$RUN_MANIFEST" ]; then
    RUN_MANIFEST="$newest_dwell"
    echo "coverage: using DWELL manifest (widened window) -> $RUN_MANIFEST" >&2
  fi
fi
SINCE="${SINCE:-}"; UNTIL="${UNTIL:-}"; MANIFEST_TECHS=""
if [ -f "$RUN_MANIFEST" ]; then
  m_start=""; m_end=""; m_techs=""   # assigned by the eval below (shellcheck SC2154)
  # start/end (attack manifest) OR since/until (baseline manifest) — accept either.
  eval "$(python3 -c '
import json, shlex, sys
d = json.load(open(sys.argv[1]))
print("m_start=" + shlex.quote(d.get("start", d.get("since", ""))))
print("m_end=" + shlex.quote(d.get("end", d.get("until", ""))))
print("m_techs=" + shlex.quote(",".join(d.get("techniques", []))))' "$RUN_MANIFEST")"
  [ -z "$SINCE" ] && SINCE="$m_start"
  [ -z "$UNTIL" ] && UNTIL="$m_end"
  MANIFEST_TECHS="$m_techs"
  echo "run manifest: $RUN_MANIFEST ($SINCE .. $UNTIL)" >&2
fi

# Run-set: explicit TECHNIQUES > manifest techniques > scenario-derived. --scenarios-dir is
# ALWAYS passed so the scenario expected_detections can be evaluated separately (review).
RUNSET_ARGS=(--scenarios-dir "$ROOT/scenarios")
[ -n "$COV_HOST" ] && RUNSET_ARGS+=(--host "$COV_HOST")
if [ -n "${TECHNIQUES:-}" ]; then
  RUNSET_ARGS+=(--techniques "$TECHNIQUES")
elif [ -n "$MANIFEST_TECHS" ]; then
  RUNSET_ARGS+=(--techniques "$MANIFEST_TECHS")
fi

# Time window: required for the LIVE range so prior runs' telemetry cannot leak in.
WINDOW_ARGS=()
if [ -n "$SINCE" ] && [ -n "$UNTIL" ]; then
  WINDOW_ARGS=(--since "$SINCE" --until "$UNTIL")
elif printf '%s' "$ES_URL" | grep -q '19200'; then
  cat >&2 <<EOF
ERROR: live coverage needs a run window so it scores only the current attack.
  Run 'make attack' / 'make attack-windows' first (writes $RUN_MANIFEST), or set
  SINCE/UNTIL explicitly. Refusing to score ALL telemetry in the range — a prior
  attack could otherwise falsely mark a technique detected.
EOF
  exit 2
fi

echo "coverage: rules=$SIGMA_DIR  es=$ES_URL  indices=$INDICES  pipeline=$PIPELINE" >&2
exec uv run --group coverage python -m range_tools.coverage \
  --rules-dir "$SIGMA_DIR" \
  --es-url "$ES_URL" \
  --indices "$INDICES" \
  --pipeline "$PIPELINE" \
  "${RUNSET_ARGS[@]}" \
  "${WINDOW_ARGS[@]}" \
  --batch-size "$BATCH_SIZE" \
  ${INSECURE_FLAG:+$INSECURE_FLAG} \
  "${AUTH_ARGS[@]}" \
  --navigator-out "$OUT_DIR/navigator-layer.json" \
  --json-out "$OUT_DIR/coverage.json"
