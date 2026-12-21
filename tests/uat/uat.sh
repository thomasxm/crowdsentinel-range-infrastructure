#!/usr/bin/env bash
# User Acceptance Tests for the crowdsentinel-range.
#
# These are the operator-facing acceptance checks: with a range already up
# (`make up`), prove the end-to-end story works — open the SSM tunnel, plant a
# dataset, and confirm CrowdSentinel can hunt the planted logs.
#
# Run:   make uat                 (defaults: ssh.cef -> cef-ssh, hunt device.product:Unix)
#        DATASET=/path/x.cef INDEX=cef-foo make uat
#
# Linux acceptance (UAT-LNX-*) is implemented below. Windows acceptance
# (UAT-WIN-*) is PENDING — added together in the next phase when enable_windows=true.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RANGE="$(cd "${HERE}/../.." && pwd)"
REGION="${AWS_REGION:-eu-west-2}"
export AWS_DEFAULT_REGION="${REGION}"

DATASET="${DATASET:-${SEED_DATA:-}}"
INDEX="${INDEX:-cef-ssh}"
LPORT="${LPORT:-9200}"
HUNT_QUERY="${HUNT_QUERY:-device.product:Unix}"          # planted honeypot data (cef-ssh)
HOST_INDEX="${HOST_INDEX:-auditbeat-*}"                   # live host telemetry shipped by Auditbeat
HOST_HUNT_QUERY="${HOST_HUNT_QUERY:-event.module:auditd}"
ES="https://localhost:${LPORT}"

tf() { terraform -chdir="${RANGE}/terraform" "$@"; }
info() { printf '[uat] %s\n' "$*"; }
pass() { printf '  \033[32mPASS\033[0m  %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$*" >&2; exit 1; }
es()   { curl -ks -u "elastic:${ESPW}" "$@"; }
# Run a hunt and echo the total_hits count ($1=query, $2=index glob). 0 if none.
hunt_hits() {
  ELASTICSEARCH_HOSTS="${ES}" ELASTICSEARCH_USERNAME=elastic ELASTICSEARCH_PASSWORD="${ESPW}" \
    VERIFY_CERTS=false crowdsentinel hunt "$1" -i "$2" -o table 2>/dev/null \
    | sed 's/\x1b\[[0-9;]*m//g' | grep -oE 'total_hits:[[:space:]]*[0-9]+' | grep -oE '[0-9]+' | head -1
}

TUNNEL_PID=""
cleanup() { [ -n "${TUNNEL_PID}" ] && kill "${TUNNEL_PID}" 2>/dev/null || true; }
trap cleanup EXIT

SIEM="$(tf output -raw siem_linux_instance_id 2>/dev/null)" \
  || fail "no range deployed (terraform output empty) — run 'make up' first"
ESPW="$(aws ssm get-parameter --name /crowdsentinel-range/es_password \
          --with-decryption --query Parameter.Value --output text)"

# ── UAT-LNX-1: SSM tunnel + ES reachable ─────────────────────────────────────
info "opening SSM tunnel localhost:${LPORT} -> ${SIEM}:9200"
aws ssm start-session --target "${SIEM}" --document-name AWS-StartPortForwardingSession \
  --parameters "{\"portNumber\":[\"9200\"],\"localPortNumber\":[\"${LPORT}\"]}" >/dev/null 2>&1 &
TUNNEL_PID=$!
ok=0
for _ in $(seq 1 30); do
  es "${ES}" >/dev/null 2>&1 && { ok=1; break; }
  sleep 2
done
if [ "${ok}" = 1 ]; then
  pass "UAT-LNX-1: SSM tunnel up, Elasticsearch reachable at ${ES}"
else
  fail "UAT-LNX-1: ES not reachable over the tunnel"
fi

# ── UAT-LNX-2: seed plants the dataset ───────────────────────────────────────
[ -f "${DATASET}" ] || fail "UAT-LNX-2: dataset not found: ${DATASET}"
ELASTICSEARCH_HOSTS="${ES}" ELASTICSEARCH_USERNAME=elastic ELASTICSEARCH_PASSWORD="${ESPW}" \
  VERIFY_CERTS=false python3 "${RANGE}/provisioning/seed/ingest_cef.py" \
  --file "${DATASET}" --index "${INDEX}"
count="$(es "${ES}/${INDEX}/_count" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("count",0))')"
if [ "${count:-0}" -gt 0 ]; then
  pass "UAT-LNX-2: ${count} events planted into ${INDEX}"
else
  fail "UAT-LNX-2: no events planted into ${INDEX}"
fi

# ── UAT-LNX-3/4: CrowdSentinel hunts planted data AND live host telemetry ────
# This is the real operator workflow: connect (tunnel, above) -> hunt the planted
# honeypot index, AND hunt the live ECS telemetry Auditbeat ships from the host.
if command -v crowdsentinel >/dev/null 2>&1; then
  hits="$(hunt_hits "${HUNT_QUERY}" "${INDEX}*")"
  if [ "${hits:-0}" -gt 0 ]; then
    pass "UAT-LNX-3: hunt \"${HUNT_QUERY}\" -i ${INDEX}* (planted honeypot) returned ${hits} hits"
  else
    fail "UAT-LNX-3: hunt of planted ${INDEX} returned no hits"
  fi

  hhits="$(hunt_hits "${HOST_HUNT_QUERY}" "${HOST_INDEX}")"
  if [ "${hhits:-0}" -gt 0 ]; then
    pass "UAT-LNX-4: hunt \"${HOST_HUNT_QUERY}\" -i ${HOST_INDEX} (live host telemetry) returned ${hhits} hits"
  else
    fail "UAT-LNX-4: hunt of live ${HOST_INDEX} returned no hits — is Auditbeat shipping?"
  fi
else
  info "crowdsentinel CLI not installed — UAT-LNX-3/4 (hunts) skipped. Install the MCP server to run them."
fi

# ── UAT-WIN-* : PENDING (next phase, enable_windows=true) ────────────────────
# UAT-WIN-1: Windows host boots, Sysmon + Winlogbeat installed, ships to SIEM ES.
# UAT-WIN-2: 'crowdsentinel hunt' finds Sysmon ProcessCreate / T1059.001 in winlogbeat-*.
info "UAT-WIN-* PENDING — Windows acceptance lands in the next phase."

info "Linux UAT complete."
