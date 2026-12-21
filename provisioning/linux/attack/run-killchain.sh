#!/usr/bin/env bash
# Curated ATT&CK kill-chain runner for the crowdsentinel-range box (Tier 1).
#
# Runs PINNED, individually-verified-safe atomic *bash commands* that were rendered at BUILD
# time by generate-killchain.py into killchain.generated.sh. No PowerShell, no powershell-yaml,
# no Atomic Red Team clone on the box — ART's Linux atomics are just bash, so we run them
# directly. Telemetry is captured by auditbeat (auditd execve/identity) + sysmon-for-linux
# (ProcessCreate/Network/File) + filebeat -> Elasticsearch, where CrowdSentinel hunts it.
#
#   run-killchain.sh             # run the chain
#   run-killchain.sh cleanup     # revert the atomics
#   KC_DRYRUN=1 run-killchain.sh # print each command, EXECUTE NOTHING (local validation)
#   PER_TEST_TIMEOUT=180 run-killchain.sh
#
# SAFETY: the command set is pinned + deny-checked (rm -rf /, mkfs, dd-to-disk, reboot, …) at
# generation time (see generate-killchain.py). This runner only executes what is in the
# generated file; it never fetches or runs a bare ATT&CK technique.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GEN="${KC_GENERATED:-${HERE}/killchain.generated.sh}"
MODE="${1:-run}"
PER_TEST_TIMEOUT="${PER_TEST_TIMEOUT:-120}"   # cap each atomic so the chain can never hang
DRYRUN="${KC_DRYRUN:-0}"
# Neutral working dir so the cwd itself isn't an investigator tell ("range-kc").
SCRATCH="${KC_SCRATCH:-/var/tmp/.cache}"
[ -f "${GEN}" ] || { echo "generated kill-chain not found at ${GEN} (run generate-killchain.py)" >&2; exit 1; }
# shellcheck source=/dev/null
. "${GEN}"

mkdir -p "${SCRATCH}"
# Pre-stage technique targets so they always act on throwaway /tmp files: T1485 overwrites
# /tmp/.sysstate.bin and T1222.002 chmods /tmp/.cache.db (its override in generate-killchain.py).
# Neither atomic ships a prereq that creates its target, so without this the chmod/overwrite hit
# a missing path and the technique telemetry is lost — defence in depth.
if [ "${MODE}" = "run" ] && [ "${DRYRUN}" != "1" ]; then
  head -c 1048576 /dev/urandom > /tmp/.sysstate.bin 2>/dev/null || true
  head -c 8192    /dev/urandom > /tmp/.cache.db    2>/dev/null || true
fi

# Decode a base64 script block and run it (or print it in dry-run). </dev/null so anything
# that reads stdin gets EOF immediately; timeout caps runtime; cd to a scratch dir so any
# find/ls-R/downloads are bounded and writable.
run_block() {
  local script; script="$(printf '%s' "${1:-}" | base64 -d 2>/dev/null)"
  [ -n "${script//[$'\n\t ']/}" ] || return 0          # nothing to run
  if [ "${DRYRUN}" = "1" ]; then printf '%s\n' "${script}"; return 0; fi
  ( cd "${SCRATCH}" && timeout "${PER_TEST_TIMEOUT}" bash -c "${script}" ) </dev/null 2>&1 | head -20 || true
}

echo "kill-chain ${MODE} starting ($(date -u +%H:%M:%SZ)) — ${#KC_STAGES[@]} stages, pinned bash atomics$([ "${DRYRUN}" = 1 ] && echo ' [DRY-RUN]')"
for entry in "${KC_STAGES[@]}"; do
  IFS='|' read -r tactic tech num <<< "${entry}"
  key="${tech}-${num}"
  if [ "${MODE}" = "cleanup" ]; then
    echo "===== [${tactic}] ${key} (${KC_NAME[$key]:-}): cleanup ====="
    run_block "${KC_CLEAN[$key]:-}"
  else
    echo "===== [${tactic}] ${key} (${KC_NAME[$key]:-}): run ($(date -u +%H:%M:%SZ)) ====="
    run_block "${KC_RUN[$key]:-}"
  fi
done
echo "kill-chain ${MODE} complete ($(date -u +%H:%M:%SZ))"
