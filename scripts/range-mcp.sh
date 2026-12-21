#!/usr/bin/env bash
# range-mcp.sh — start the CrowdSentinel MCP server against the crowdsentinel-range ES.
#
# This is RANGE GLUE only. It does not reimplement the server: it (1) brings up the
# SSM tunnel to the remote, private range Elasticsearch and KEEPS IT ALIVE for as long
# as this script runs (a keepalive defeats SSM's ~20-min idle timeout, and it
# auto-reconnects if the tunnel drops), (2) points the CS repo's .env at it (ES
# password from SSM — nothing secret typed or committed), then (3) hands off to the CS
# repo's ORIGINAL start script `switch-transport.sh`, so you keep its live log output.
#
#   ./scripts/range-mcp.sh                  # http transport (default): live logs here, Claude over HTTP
#   ./scripts/range-mcp.sh stdio            # stdio transport: logs to /tmp/crowdsentinel/mcp-server.log
#   KEEPALIVE_SECS=60 ./scripts/range-mcp.sh   # tune the tunnel keepalive interval (default 120s)
#   Ctrl+C                          # stops the server, keepalive, and tunnel
#   ./scripts/range-mcp.sh watch           # in another terminal: every CS tool Claude calls, live (make mcp-watch)
set -uo pipefail
export AWS_DEFAULT_REGION="${AWS_REGION:-eu-west-2}"   # override with AWS_REGION=...

# Resolve repos from this script's own (symlink-safe) location so the defaults are
# portable — no personal paths baked in. This script lives at
# <crowdsentinel-range>/scripts/range-mcp.sh, so RANGE_REPO is its parent dir. The CS
# MCP server repo is expected as a sibling clone of the range repo; auto-detect the one
# that actually holds switch-transport.sh (covers the public 'CrowdSentinels-AI-MCP'
# name and local checkouts). Override either with RANGE_REPO=... / CS_REPO=...
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
RANGE_REPO="${RANGE_REPO:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
# shellcheck source=SCRIPTDIR/cs_repo.sh
. "${SCRIPT_DIR}/cs_repo.sh"
CS_REPO="$(find_cs_repo "${RANGE_REPO}")" || CS_REPO="${RANGE_REPO}/../CrowdSentinels-AI-MCP"
LPORT="${LPORT:-19200}"
VR_LPORT="${VR_LPORT:-8001}"   # local port for the Velociraptor API SSM tunnel (-> 8001)
KEEPALIVE_SECS="${KEEPALIVE_SECS:-120}"   # < SSM idle timeout (default 20m); keeps the tunnel warm
TRANSPORT="${1:-http}"
log() { printf '[range-mcp] %s\n' "$*" >&2; }

[ -x "${CS_REPO}/switch-transport.sh" ] \
  || { log "FATAL: CS start script not found at ${CS_REPO}/switch-transport.sh — set CS_REPO=/path/to/CrowdSentinels-AI-MCP"; exit 1; }

# This terminal, back to normal blocking writes: a terminal an earlier program left non-blocking
# (O_NONBLOCK) fails a write to a busy screen instead of waiting, which killed the old watch after
# its first line and dropped the server's output (2026-12-05).
python3 -c 'import os; [os.set_blocking(f, True) for f in (0, 1, 2) if os.isatty(f)]' 2>/dev/null || true
VIEW=(python3 -u "${SCRIPT_DIR}/mcp_log_view.py")

# ── watch: every CrowdSentinel tool call, live, for another terminal (no AWS, no tunnel) ──
# The server's own terminal shows the same (below); this is CrowdSentinel's own `crowdsentinel watch`,
# which follows the server's log file, so it also works for a server started elsewhere.
if [ "${TRANSPORT}" = "watch" ]; then
  exec "${CS_REPO}/.venv/bin/crowdsentinel" watch
fi

# ── Tunnel lifecycle ─────────────────────────────────────────────────────────
# The current tunnel PID lives in a file so the keepalive monitor (a background
# subshell) and the cleanup trap (the parent) always agree on what to kill, even
# after a reconnect spawns a new SSM session.
TUNNEL_PIDFILE="$(mktemp)"
VR_TUNNEL_PIDFILE="$(mktemp)"
MONITOR_PID=""
# Reachability probe. 6s (not 3s) so a momentarily BUSY single-node ES — slow to
# answer but perfectly alive — isn't mistaken for a dropped tunnel.
es_up() { curl -sk -o /dev/null --max-time 6 "https://localhost:${LPORT}" 2>/dev/null; }
# Velociraptor API is gRPC (not HTTP) — probe the local listener with a TCP connect.
vr_up() { timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/${VR_LPORT}" 2>/dev/null; }

# IMPORTANT: the SSM port-forward is held by a session-manager-plugin child, NOT the
# aws wrapper ($!), and it only dies on a direct kill -9 of ITS pid (it ignores
# SIGTERM via the parent/group). So we record the actual LISTENER pid on LPORT.
port_pid() { ss -ltnpH 2>/dev/null | awk -v a="127.0.0.1:${LPORT}" '$4==a' | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2; }
port_pid_at() { ss -ltnpH 2>/dev/null | awk -v a="127.0.0.1:$1" '$4==a' | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2; }
# Is the local forward LISTENER still up? A live listener that's merely slow to answer
# (busy ES) is NOT a dropped tunnel — only a vanished listener is a definite drop.
tunnel_listening() { [ -n "$(port_pid)" ]; }
kill_pidfile() { local tp; tp="$(cat "$1" 2>/dev/null || true)"; [ -n "${tp}" ] && kill -9 "${tp}" 2>/dev/null || true; : > "$1"; }
kill_tunnel() { kill_pidfile "${TUNNEL_PIDFILE}"; }
kill_vr_tunnel() { kill_pidfile "${VR_TUNNEL_PIDFILE}"; }

cleanup() {
  [ -n "${MONITOR_PID}" ] && kill "${MONITOR_PID}" 2>/dev/null || true
  kill_tunnel; kill_vr_tunnel
  rm -f "${TUNNEL_PIDFILE}" "${VR_TUNNEL_PIDFILE}"
}
trap cleanup EXIT INT TERM

open_tunnel() {  # (re)open the SSM port-forward; record the LISTENER pid; wait until reachable
  aws ssm start-session --target "${SIEM}" --document-name AWS-StartPortForwardingSession \
    --parameters "{\"portNumber\":[\"9200\"],\"localPortNumber\":[\"${LPORT}\"]}" >/dev/null 2>&1 &
  for _ in $(seq 1 30); do es_up && { port_pid > "${TUNNEL_PIDFILE}"; return 0; }; sleep 1; done
  return 1
}

open_vr_tunnel() {  # (re)open the Velociraptor API SSM port-forward (8001 -> 8001)
  aws ssm start-session --target "${SIEM}" --document-name AWS-StartPortForwardingSession \
    --parameters "{\"portNumber\":[\"8001\"],\"localPortNumber\":[\"${VR_LPORT}\"]}" >/dev/null 2>&1 &
  for _ in $(seq 1 30); do vr_up && { port_pid_at "${VR_LPORT}" > "${VR_TUNNEL_PIDFILE}"; return 0; }; sleep 1; done
  return 1
}

# Does a VR api_client.yaml actually AUTHENTICATE against the live server? vr_up() only
# proves the TCP port forwards; a config left over from a PRIOR range deploy passes that
# probe but fails the gRPC mTLS handshake (CERTIFICATE_VERIFY_FAILED). This runs the REAL
# client (the same code path the MCP server uses) so a stale cache is detected, not trusted.
vr_auth_ok() {
  [ -x "${CS_REPO}/.venv/bin/python3" ] || return 0   # no venv -> can't probe -> assume ok
  ( cd "${CS_REPO}" && VELOCIRAPTOR_API_CONFIG="$1" "${CS_REPO}/.venv/bin/python3" - <<'PY'
import asyncio, os, sys
try:
    from src.clients.velociraptor_client import VelociraptorClient
    vr = VelociraptorClient(os.environ["VELOCIRAPTOR_API_CONFIG"])
    asyncio.run(vr.run_vql("SELECT client_id FROM clients() LIMIT 1"))
except Exception:
    sys.exit(1)
PY
  ) >/dev/null 2>&1
}

# Fetch the MCP api_client.yaml from the SIEM host (base64 over SSM RunCommand — the
# config is >4KB so it is NOT an SSM param). No terraform dependency; uses the SIEM id.
fetch_vr_config() {
  local out="$1" cid status b64
  cid="$(aws ssm send-command --instance-ids "${SIEM}" --document-name AWS-RunShellScript \
    --parameters '{"commands":["base64 -w0 /etc/velociraptor/api_client.yaml"]}' \
    --query Command.CommandId --output text 2>/dev/null)" || return 1
  for _ in $(seq 1 30); do
    status="$(aws ssm get-command-invocation --command-id "${cid}" --instance-id "${SIEM}" \
      --query Status --output text 2>/dev/null || echo Pending)"
    case "${status}" in Success|Failed) break ;; esac; sleep 2
  done
  [ "${status}" = Success ] || return 1
  b64="$(aws ssm get-command-invocation --command-id "${cid}" --instance-id "${SIEM}" \
    --query StandardOutputContent --output text 2>/dev/null)" || return 1
  mkdir -p "$(dirname "${out}")"
  printf '%s' "${b64}" | base64 -d > "${out}" 2>/dev/null
  [ -s "${out}" ]
}

# Resolve the range SIEM host (by tag; survives redeploys) — needed for (re)connects.
SIEM="$(aws ec2 describe-instances \
  --filters "Name=tag:Name,Values=crowdsentinel-range-siem-linux" \
            "Name=instance-state-name,Values=running" \
  --query 'Reservations[0].Instances[0].InstanceId' --output text 2>/dev/null)"
[ -n "${SIEM}" ] && [ "${SIEM}" != "None" ] \
  || { log "FATAL: running crowdsentinel-range SIEM instance not found (is the range deployed?)"; exit 1; }

if es_up; then
  log "localhost:${LPORT} already reachable; reusing existing tunnel"
else
  log "opening SSM tunnel localhost:${LPORT} -> ${SIEM}"
  open_tunnel || { log "FATAL: SSM tunnel did not come up on :${LPORT}"; exit 1; }
  log "tunnel established"
fi

# ── Velociraptor: make the server VR-ready automatically ─────────────────────
# Open the API tunnel first (it's independent of the config), then ensure we have a
# VALID api_client.yaml: fetch it if missing, and RE-fetch if a cached copy is stale
# (fails the mTLS auth probe — typically because the range was redeployed since). Export
# it so switch-transport.sh -> the MCP server registers the VR + cross-correlation tools.
# Non-fatal: an ES-only range still works if VR isn't deployed.
VR_ENABLED=0
VR_CONFIG="${VELOCIRAPTOR_API_CONFIG:-${RANGE_REPO}/.vr/api_client.yaml}"
VR_CONFIG_IS_DEFAULT=0; [ -z "${VELOCIRAPTOR_API_CONFIG:-}" ] && VR_CONFIG_IS_DEFAULT=1

# Bring the API tunnel up so the auth probe (and the MCP server) can reach :8001.
if vr_up; then
  log "localhost:${VR_LPORT} already reachable; reusing existing Velociraptor tunnel"
else
  log "opening SSM tunnel localhost:${VR_LPORT} -> ${SIEM} (Velociraptor API)"
  if open_vr_tunnel; then log "Velociraptor API tunnel established"
  else log "WARN: Velociraptor tunnel did not come up on :${VR_LPORT}"; fi
fi

# Decide whether to (re)fetch: missing/empty, or present-but-stale (auth probe fails).
# A user-supplied VELOCIRAPTOR_API_CONFIG that fails is reported but NOT overwritten.
need_fetch=0
if [ ! -s "${VR_CONFIG}" ]; then
  need_fetch=1
elif vr_up && ! vr_auth_ok "${VR_CONFIG}"; then
  if [ "${VR_CONFIG_IS_DEFAULT}" = 1 ]; then
    log "cached Velociraptor config is STALE (mTLS auth failed — range likely redeployed); re-fetching"
    need_fetch=1
  else
    log "WARN: VELOCIRAPTOR_API_CONFIG=${VR_CONFIG} failed auth against the live server; not overwriting a user-supplied file"
  fi
fi
if [ "${need_fetch}" = 1 ]; then
  VR_CONFIG="${RANGE_REPO}/.vr/api_client.yaml"   # always (re)fetch to the default path
  log "fetching Velociraptor api_client.yaml from ${SIEM} -> ${VR_CONFIG}"
  if fetch_vr_config "${VR_CONFIG}"; then
    chmod 600 "${VR_CONFIG}" 2>/dev/null || true
    log "wrote ${VR_CONFIG}"
  else
    log "WARN: could not fetch Velociraptor config (VR tools will not register)"; VR_CONFIG=""
  fi
fi

if [ -n "${VR_CONFIG}" ] && [ -s "${VR_CONFIG}" ]; then
  export VELOCIRAPTOR_API_CONFIG="${VR_CONFIG}"
  VR_ENABLED=1
  log "Velociraptor ENABLED: VELOCIRAPTOR_API_CONFIG=${VELOCIRAPTOR_API_CONFIG}"
fi

# Keepalive + auto-reconnect for BOTH tunnels: every KEEPALIVE_SECS the es_up probe
# pushes traffic through the ES tunnel (resetting SSM's idle timer); if either tunnel
# is down, re-dial it. Runs until the script exits (the trap kills it).
# DEBOUNCED: a single slow probe no longer bounces the tunnel. We reconnect only when
# the local listener has actually vanished (a real drop) or the probe fails
# ${FAIL_THRESHOLD} consecutive cycles — so heavy ES load (a real investigation or a
# bulk scan) keeps the connection it needs instead of having it killed underneath it.
FAIL_THRESHOLD="${TUNNEL_FAIL_THRESHOLD:-2}"
monitor_tunnel() {
  local es_fails=0 vr_fails=0
  while true; do
    sleep "${KEEPALIVE_SECS}"
    if es_up; then
      es_fails=0
    else
      es_fails=$((es_fails + 1))
      if ! tunnel_listening; then
        log "ES tunnel listener gone — reconnecting"; kill_tunnel
        if open_tunnel; then log "ES tunnel reconnected"; es_fails=0; else log "WARN: ES reconnect failed; retry next cycle"; fi
      elif [ "${es_fails}" -ge "${FAIL_THRESHOLD}" ]; then
        log "ES probe failed ${es_fails}x consecutively (listener up) — reconnecting"; kill_tunnel
        if open_tunnel; then log "ES tunnel reconnected"; es_fails=0; else log "WARN: ES reconnect failed; retry next cycle"; fi
      else
        log "ES slow to answer (${es_fails}/${FAIL_THRESHOLD}; listener up) — ES busy, NOT bouncing tunnel"
      fi
    fi
    if [ "${VR_ENABLED}" = 1 ]; then
      if vr_up; then
        vr_fails=0
      else
        vr_fails=$((vr_fails + 1))
        if [ "${vr_fails}" -ge "${FAIL_THRESHOLD}" ]; then
          log "Velociraptor tunnel down (${vr_fails}x) — reconnecting"; kill_vr_tunnel
          if open_vr_tunnel; then log "Velociraptor tunnel reconnected"; vr_fails=0; else log "WARN: VR reconnect failed; retry next cycle"; fi
        else
          log "Velociraptor probe failed (${vr_fails}/${FAIL_THRESHOLD}; not bouncing yet)"
        fi
      fi
    fi
  done
}
monitor_tunnel &
MONITOR_PID=$!
log "tunnel keepalive active (every ${KEEPALIVE_SECS}s; ES$([ "${VR_ENABLED}" = 1 ] && echo ' + Velociraptor'); auto-reconnects)"

# ── Point the CS repo .env at the range ES (password from SSM; alnum; mode 600). ──
ESPW="$(aws ssm get-parameter --name /crowdsentinel-range/es_password \
  --with-decryption --query Parameter.Value --output text 2>/dev/null)" \
  || { log "FATAL: could not fetch ES password from SSM /crowdsentinel-range/es_password"; exit 1; }
umask 077
# Only the Elasticsearch/MCP lines are ours: every other line (threat-intel API keys, ...) is kept.
# (It used to rewrite the whole file, wiping keys the user had put there.)
ENV_FILE="${CS_REPO}/.env"
ENV_KEYS='^(ELASTICSEARCH_HOSTS|ELASTICSEARCH_USERNAME|ELASTICSEARCH_PASSWORD|ELASTICSEARCH_API_KEY|ELASTICSEARCH_CLOUD_ID|VERIFY_CERTS|DISABLE_HIGH_RISK_OPERATIONS|MCP_SERVER_HOST|MCP_SERVER_PORT)='
{
  grep -vE "${ENV_KEYS}|^# (Auto-generated by range-mcp.sh|crowdsentinel-range Elasticsearch via the SSM tunnel)" "${ENV_FILE}" 2>/dev/null || true
  cat <<EOF
# Auto-generated by range-mcp.sh — points the CrowdSentinel MCP server at the
# crowdsentinel-range Elasticsearch via the SSM tunnel. Gitignored; mode 600.
ELASTICSEARCH_HOSTS=https://localhost:${LPORT}
ELASTICSEARCH_USERNAME=elastic
ELASTICSEARCH_PASSWORD=${ESPW}
VERIFY_CERTS=false
DISABLE_HIGH_RISK_OPERATIONS=true
MCP_SERVER_HOST=127.0.0.1
MCP_SERVER_PORT=8000
EOF
} > "${ENV_FILE}.range-mcp.tmp" && mv "${ENV_FILE}.range-mcp.tmp" "${ENV_FILE}"
log "wrote the Elasticsearch lines of ${ENV_FILE} (range ES via tunnel; other lines kept)"

# ── Hand off to the ORIGINAL CS start script (foreground; trap tears down on exit). ──
log "starting CrowdSentinel MCP server via switch-transport.sh ${TRANSPORT}"
cd "${CS_REPO}" || { log "FATAL: cannot cd to ${CS_REPO}"; exit 1; }
if [ "${TRANSPORT}" = "stdio" ]; then
  ./switch-transport.sh "${TRANSPORT}"  # stdout is the MCP channel: nothing may read or reshape it
else
  # The server's log lines to its stdout (not straight to /dev/tty), shown through mcp_log_view.py:
  # one coloured line per tool call and per result, the HTTP access lines left out.
  CROWDSENTINEL_LOG_TO_TTY=false ./switch-transport.sh "${TRANSPORT}" 2>&1 | "${VIEW[@]}"
fi
