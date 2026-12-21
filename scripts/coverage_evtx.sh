#!/usr/bin/env bash
# Offline EVTX coverage scorecard (Phase A, Initiative 1).
#
# The range's evtx-attack-samples corpus is stored with RAW Sysmon field names
# (winlog.event_data.Image, ...), not ECS — so the pySigma ECS pipelines used by
# `make coverage` do not map onto it. Hayabusa is the right tool here: it consumes
# raw .evtx with native Sigma rules and prints an ATT&CK tactic/technique summary.
#
# This is a thin, dependency-checked wrapper. It requires the `hayabusa` binary
# (https://github.com/Yamato-Security/hayabusa); the EVTX samples come from evtx_samples.sh
# (fetched at the pinned commit when missing). No AWS needed.
#
# Env:
#   EVTX_DIR  directory of .evtx files (default .cache/evtx-attack-samples, fetched if missing)
#   OUT_DIR   where to write the timeline (default .coverage-report)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT/.coverage-report}"
# shellcheck source=SCRIPTDIR/evtx_samples.sh
. "$ROOT/scripts/evtx_samples.sh"

if ! command -v hayabusa >/dev/null 2>&1; then
  cat >&2 <<'MSG'
hayabusa not found on PATH.

  coverage-evtx scans the raw EVTX attack-sample corpus with Sigma and prints an
  ATT&CK technique summary. Install hayabusa (Rust, single binary) from:
      https://github.com/Yamato-Security/hayabusa/releases
  then re-run:  make coverage-evtx
MSG
  exit 127
fi

EVTX_DIR="$(resolve_evtx_dir)" || exit 2

mkdir -p "$OUT_DIR"
OUT="$OUT_DIR/hayabusa-timeline.csv"
echo "scanning $EVTX_DIR with hayabusa -> $OUT" >&2
# csv-timeline prints a per-tactic/technique summary to stdout and writes the
# full timeline (incl. MITRE tags) to the CSV. -w shows progress; -p std profile.
hayabusa csv-timeline -d "$EVTX_DIR" -o "$OUT" -p standard -w
echo "full timeline -> $OUT" >&2
