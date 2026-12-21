#!/usr/bin/env bash
# Range Linux SIEM-host bootstrap (run via SSM Run Command, Ubuntu 22.04).
#
# Stands up single-node Elasticsearch, extracts its auto-generated CA, installs
# auditd + the curated ruleset, installs Auditbeat (primary ECS source) + Filebeat,
# renders their configs, runs `beat setup`, and starts everything. Idempotent.
#
# ES_PASSWORD is read from SSM Parameter Store on the real host:
#   export ES_PASSWORD="$(aws ssm get-parameter --name /crowdsentinel-range/es_password \
#     --with-decryption --query Parameter.Value --output text)"
set -euo pipefail

BEAT_VERSION="${BEAT_VERSION:-8.15.3}"
# Pinned versions (validated on the range AMI 2026-06-06; bump deliberately). Plan §15: the golden
# AMI freezes these — pinning here keeps non-AMI builds reproducible too.
DOCKER_VERSION="${DOCKER_VERSION:-5:29.5.3-1~ubuntu.22.04~jammy}"
CONTAINERD_VERSION="${CONTAINERD_VERSION:-2.2.4-1~ubuntu.22.04~jammy}"
COMPOSE_PLUGIN_VERSION="${COMPOSE_PLUGIN_VERSION:-5.1.4-1~ubuntu.22.04~jammy}"
SYSMON_VERSION="${SYSMON_VERSION:-1.5.2}"
# The ATT&CK kill-chain needs NO runtime install: it is pre-rendered to bash at BUILD time
# (attack/killchain.generated.sh, via generate-killchain.py) — so there is no PowerShell, no
# powershell-yaml, and no atomic-red-team clone on the box. ART's Linux atomics are just bash.
ES_HOST="${ES_HOST:-https://localhost:9200}"
ES_USER="${ES_USER:-elastic}"
CA_PATH="${CA_PATH:-/etc/crowdsentinel/ca.crt}"
# Velociraptor server + Linux client. Pinned; bump deliberately. Set
# ENABLE_VELOCIRAPTOR=false to skip (e.g. lean SIEM-only runs).
VELOCIRAPTOR_VERSION="${VELOCIRAPTOR_VERSION:-0.76.6}"
ENABLE_VELOCIRAPTOR="${ENABLE_VELOCIRAPTOR:-true}"
VR_DIR="/etc/velociraptor"
VR_BIN="/usr/local/bin/velociraptor"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

: "${ES_PASSWORD:?ES_PASSWORD must be set (from SSM Parameter Store)}"

log() { printf '[install] %s\n' "$*"; }

require_root() {
  if [ "$(id -u)" -ne 0 ]; then echo "must run as root" >&2; exit 1; fi
}

# The range has NO IPv6 egress, but the Ubuntu apt mirrors resolve to AAAA (IPv6) records
# first — so apt tries IPv6, fails with "Network is unreachable", and the (early-boot-flaky)
# IPv4 fallback can time out, failing the whole provision. Force IPv4 + add retries so apt
# is deterministic. Verified: `apt-get -o Acquire::ForceIPv4=true update` fetches fine.
configure_apt_net() {
  log "pinning apt to IPv4 (+retries) — range has no IPv6 egress"
  cat > /etc/apt/apt.conf.d/99-range-net <<'EOF'
Acquire::ForceIPv4 "true";
Acquire::Retries "3";
EOF
}

install_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    log "docker + compose plugin present"; return
  fi
  # docker-compose-plugin (the `docker compose` v2 syntax this script uses) is NOT in
  # Ubuntu's repos — it only ships from Docker's official apt repo, so add that first.
  log "installing docker engine + compose plugin (Docker official repo)"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  apt-get install -y ca-certificates curl gnupg
  install -m 0755 -d /etc/apt/keyrings
  if [ ! -f /etc/apt/keyrings/docker.gpg ]; then
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg
  fi
  # shellcheck disable=SC1091
  . /etc/os-release
  printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu %s stable\n' \
    "$(dpkg --print-architecture)" "${VERSION_CODENAME}" > /etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y docker-ce="${DOCKER_VERSION}" docker-ce-cli="${DOCKER_VERSION}" \
    containerd.io="${CONTAINERD_VERSION}" docker-compose-plugin="${COMPOSE_PLUGIN_VERSION}"
  systemctl enable --now docker
}

start_elasticsearch() {
  # ES needs vm.max_map_count >= 262144 for mmapfs; the host default (65530) only
  # WARNs in single-node mode but is cheap to fix and avoids mmap edge cases.
  sysctl -w vm.max_map_count=262144 >/dev/null 2>&1 || true
  log "starting single-node Elasticsearch"
  # Persist ES_PASSWORD to .env (mode 600) so the compose is self-sufficient: a later
  # `docker compose up` after a reboot or a manual restart works WITHOUT re-supplying the env
  # (docker compose auto-reads .env). Without this, recreating the container fails with
  # "required variable ES_PASSWORD is missing".
  ( umask 077; printf 'ES_PASSWORD=%s\n' "${ES_PASSWORD}" > "${HERE}/elasticsearch/.env" )
  ( cd "${HERE}/elasticsearch" && docker compose up -d )
  log "waiting for ES health (TLS auto-config + built-in assets can take a few minutes)"
  for _ in $(seq 1 60); do
    if docker exec cs-range-es curl -fsk -u "elastic:${ES_PASSWORD}" https://localhost:9200 >/dev/null 2>&1; then
      log "ES is up"; return 0
    fi
    sleep 5
  done
  echo "ES did not become healthy after 300s; last 50 log lines:" >&2
  docker logs --tail 50 cs-range-es >&2 2>&1 || true
  exit 1
}

extract_ca() {
  log "extracting ES HTTP CA -> ${CA_PATH}"
  mkdir -p "$(dirname "${CA_PATH}")"
  docker cp cs-range-es:/usr/share/elasticsearch/config/certs/http_ca.crt "${CA_PATH}"
  chmod 0644 "${CA_PATH}"
  # Publish the (public) CA to SSM so the Windows host can trust this ES (review H4).
  if command -v aws >/dev/null 2>&1; then
    log "publishing ES CA to SSM /crowdsentinel-range/es_ca"
    aws ssm put-parameter --name /crowdsentinel-range/es_ca --type String \
      --overwrite --value "$(cat "${CA_PATH}")" >/dev/null || log "WARN: could not publish CA to SSM"
  fi
}

install_auditd() {
  # Auditbeat's auditd module IS the audit collector here (review C4). The OS auditd
  # daemon would fight Auditbeat over the single kernel audit netlink, so install the
  # package for tooling (auditctl) but keep the daemon DISABLED — Auditbeat owns audit
  # and loads the curated rules itself (see configure_beats).
  log "installing audit tooling (daemon stays disabled; Auditbeat owns the audit netlink)"
  apt-get install -y auditd audispd-plugins
  systemctl disable --now auditd 2>/dev/null || true
}

install_sysmon_linux() {
  # Sysmon for Linux (eBPF): rich ProcessCreate/NetworkConnect/FileCreate telemetry.
  # Verified to install + run on this AMI (kernel BTF present). Events are emitted to
  # syslog as program "sysmon"; route them to a dedicated file so Filebeat ships a
  # clean 'sysmon-linux' source instead of flooding system.syslog.
  if ! command -v sysmon >/dev/null 2>&1; then
    log "installing Sysmon for Linux (Microsoft apt repo)"
    curl -fsSL "https://packages.microsoft.com/config/ubuntu/22.04/packages-microsoft-prod.deb" -o /tmp/ms-prod.deb
    dpkg -i /tmp/ms-prod.deb
    apt-get update -y
    apt-get install -y sysmonforlinux="${SYSMON_VERSION}"
  fi
  log "starting Sysmon for Linux (default config)"
  sysmon -accepteula -i >/dev/null 2>&1 || true   # idempotent; no-op if already running
  cat > /etc/rsyslog.d/49-sysmon.conf <<'RSYSLOG'
if $programname == 'sysmon' then /var/log/sysmon-linux.log
& stop
RSYSLOG
  systemctl restart rsyslog 2>/dev/null || true
}

install_human() {
  # MITRE human (pyhuman) — benign baseline activity (Chrome browsing, web search, downloads,
  # shell commands) so the host isn't pristine. Vendored + patched for headless Chrome at
  # ${HERE}/human/pyhuman (see human/VENDORED.md). Runs as a dedicated low-priv user via systemd;
  # its Chrome/shell/network activity is captured by sysmon-for-linux + auditbeat + filebeat.
  log "installing MITRE human (pyhuman) benign-activity generator"
  apt-get install -y python3-venv
  if ! command -v google-chrome >/dev/null 2>&1; then
    curl -fsSL -o /tmp/chrome.deb https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb
    apt-get install -y /tmp/chrome.deb
  fi
  id range-human >/dev/null 2>&1 || useradd -r -m -d /home/range-human -s /usr/sbin/nologin range-human
  install -d -o range-human -g range-human /home/range-human/Downloads
  rm -rf /opt/range-human && cp -r "${HERE}/human/pyhuman" /opt/range-human
  python3 -m venv /opt/range-human/venv
  /opt/range-human/venv/bin/pip install --quiet --upgrade pip
  /opt/range-human/venv/bin/pip install --quiet -r /opt/range-human/requirements.txt
  chown -R range-human:range-human /opt/range-human
  cat > /etc/systemd/system/range-human.service <<'UNIT'
[Unit]
Description=CrowdSentinel range - benign human activity (pyhuman)
After=network-online.target
Wants=network-online.target
[Service]
User=range-human
WorkingDirectory=/opt/range-human
Environment=HOME=/home/range-human
ExecStart=/opt/range-human/venv/bin/python /opt/range-human/human.py --taskinterval 20 --clustersize 4 --taskgroupinterval 300
Restart=always
RestartSec=20
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now range-human.service
}

verify_killchain() {
  # No runtime install needed: the kill-chain is pre-rendered to bash in the bundle
  # (attack/killchain.generated.sh). Just make the runner executable and sanity-check the
  # generated file is present. The chain is RUN ON DEMAND via `make attack`.
  log "verifying pre-rendered kill-chain (no pwsh / powershell-yaml / ART clone)"
  chmod +x "${HERE}/attack/run-killchain.sh" 2>/dev/null || true
  [ -f "${HERE}/attack/killchain.generated.sh" ] \
    || { echo "killchain.generated.sh missing from bundle (run generate-killchain.py)" >&2; return 1; }
}

install_beats() {
  log "installing Auditbeat + Filebeat ${BEAT_VERSION}"
  local arch deb_base
  arch="$(dpkg --print-architecture)"
  deb_base="https://artifacts.elastic.co/downloads/beats"
  for beat in auditbeat filebeat; do
    local deb="/tmp/${beat}-${BEAT_VERSION}-${arch}.deb"
    curl -fsSL -o "${deb}" "${deb_base}/${beat}/${beat}-${BEAT_VERSION}-${arch}.deb"
    dpkg -i "${deb}" || apt-get install -f -y
  done
}

render() {
  # Substitute the template placeholders without needing Jinja on the host
  # (range_tools renders the same templates in CI; sed is the host equivalent).
  sed -e "s|{{ es_host }}|${ES_HOST}|g" \
      -e "s|{{ es_username }}|${ES_USER}|g" \
      -e "s|{{ ca_cert_path }}|${CA_PATH}|g" "$1"
}

configure_beats() {
  log "rendering Beats configs"
  render "${HERE}/auditbeat.yml.j2" > /etc/auditbeat/auditbeat.yml
  render "${HERE}/filebeat.yml.j2" > /etc/filebeat/filebeat.yml
  install -d -m 0750 /etc/auditbeat/audit.rules.d
  # Auditbeat's auditd module rejects auditd CONTROL directives (-D/-b/-f); it manages
  # those via backlog_limit/failure_mode in auditbeat.yml. Ship only the -w/-a rules.
  grep -vE '^[[:space:]]*-(D|b|f)([[:space:]]|$)' "${HERE}/auditd/crowdsentinel.rules" \
    > /etc/auditbeat/audit.rules.d/crowdsentinel.conf
  chmod 0640 /etc/auditbeat/audit.rules.d/crowdsentinel.conf

  # Store the ES password in each Beat keystore so the ${ES_PASSWORD} config ref
  # resolves without a plaintext password in the YAML.
  for beat in auditbeat filebeat; do
    printf '%s' "${ES_PASSWORD}" | "${beat}" keystore create --force >/dev/null 2>&1 || true
    printf '%s' "${ES_PASSWORD}" | "${beat}" keystore add ES_PASSWORD --stdin --force
  done
}

setup_and_start() {
  # One-time index-template + ingest-pipeline setup against ES (review C2/H3).
  log "auditbeat/filebeat setup (index templates + pipelines)"
  auditbeat setup -e --index-management --pipelines
  filebeat setup -e --index-management --pipelines
  systemctl enable --now auditbeat filebeat
  # Honest verification: a Beat can "start" then crash-loop; confirm each is actually
  # active and fail loudly (with its journal) if not, so provision never reports a
  # false success with a dead collector (review: no silent failures).
  sleep 8
  for svc in auditbeat filebeat; do
    if ! systemctl is-active --quiet "${svc}"; then
      echo "${svc} is not active after start; recent journal:" >&2
      journalctl -u "${svc}" --no-pager 2>&1 | tail -25 >&2
      exit 1
    fi
  done
  log "done — auditbeat + filebeat active"
}

# Velociraptor server + a local Linux client. Generates a self-signed deployment,
# points clients at this host's PRIVATE IP (intra-VPC frontend on 8000), and publishes
# the client config + the MCP api_client.yaml to SSM (mirrors extract_ca). The API
# (127.0.0.1:8001) and GUI (127.0.0.1:8889) are loopback-only — reached via SSM tunnel.
# Verified against velociraptor v0.76.6 config schema.
setup_velociraptor() {
  if [ "${ENABLE_VELOCIRAPTOR}" != "true" ]; then
    log "Velociraptor disabled (ENABLE_VELOCIRAPTOR=${ENABLE_VELOCIRAPTOR}); skipping"
    return 0
  fi
  command -v aws >/dev/null 2>&1 || { log "WARN: aws CLI missing; skipping Velociraptor"; return 0; }

  # The caller runs us as `setup_velociraptor || log WARN` to keep VR non-fatal to the
  # overall deploy — but that `||` disables `set -e` for this entire function body, so a
  # mid-setup failure (config generate, systemctl enable) would be swallowed and we'd
  # publish a client config + report success while the server is actually dead, leaving
  # Windows clients pointed at a non-running frontend. Do the real work in an errexit
  # subshell so ANY step failure aborts it (non-zero -> the caller's WARN fires) instead
  # of silently continuing. `umask 077` (+ explicit chmod) keeps the generated server
  # config and admin api_client.yaml — private keys / admin API creds — from landing
  # world-readable under ${VR_DIR} on Ubuntu's default root umask (022).
  (
    set -euo pipefail
    umask 077
    log "installing Velociraptor server + Linux client (v${VELOCIRAPTOR_VERSION})"
    mkdir -p "${VR_DIR}"
    chmod 0700 "${VR_DIR}"

    # 1. Pinned binary.
    if [ ! -x "${VR_BIN}" ]; then
      url="https://github.com/Velocidex/velociraptor/releases/download/v${VELOCIRAPTOR_VERSION}/velociraptor-v${VELOCIRAPTOR_VERSION}-linux-amd64"
      log "downloading ${url}"
      curl -fsSL --retry 3 -o "${VR_BIN}" "${url}"
      chmod 0755 "${VR_BIN}"   # public binary — undo umask 077 so all users can exec it
    fi
    "${VR_BIN}" version >/dev/null 2>&1 || { log "WARN: velociraptor binary not runnable; skipping"; exit 0; }

    # 2. Private IP (IMDSv2) for intra-VPC client->server reachability.
    token="$(curl -fsS -X PUT 'http://169.254.169.254/latest/api/token' \
      -H 'X-aws-ec2-metadata-token-ttl-seconds: 300' 2>/dev/null || true)"
    ip="$(curl -fsS -H "X-aws-ec2-metadata-token: ${token}" \
      http://169.254.169.254/latest/meta-data/local-ipv4 2>/dev/null || echo 127.0.0.1)"
    log "Velociraptor frontend will advertise https://${ip}:8000/"

    # 3. Server config (idempotent). Point clients at the private IP; Frontend binds
    #    0.0.0.0:8000 by default, API/GUI bind 127.0.0.1 by default (kept loopback).
    if [ ! -f "${VR_DIR}/server.config.yaml" ]; then
      "${VR_BIN}" config generate > "${VR_DIR}/server.config.yaml"
      sed -i "s|  - https://localhost:8000/|  - https://${ip}:8000/|" "${VR_DIR}/server.config.yaml"
    fi

    # 4. Derived client config (inherits the patched server_urls) + MCP api_client.yaml.
    "${VR_BIN}" --config "${VR_DIR}/server.config.yaml" config client > "${VR_DIR}/client.config.yaml"
    [ -f "${VR_DIR}/api_client.yaml" ] || "${VR_BIN}" --config "${VR_DIR}/server.config.yaml" \
      config api_client --name mcp --role administrator "${VR_DIR}/api_client.yaml"
    # Explicitly lock down the generated configs (server config has the CA private key,
    # api_client.yaml has admin API creds). Belt-and-braces over umask 077: also re-secures
    # files left world-readable by a prior run that predates this hardening (the `[ ! -f ]`
    # guards above skip regeneration, so the umask alone wouldn't fix an existing file).
    chmod 0600 "${VR_DIR}/server.config.yaml" "${VR_DIR}/client.config.yaml" "${VR_DIR}/api_client.yaml"

    # 5. systemd services: server frontend + local Linux client.
    cat > /etc/systemd/system/velociraptor-server.service <<UNIT
[Unit]
Description=Velociraptor server (frontend)
After=network-online.target
Wants=network-online.target
[Service]
ExecStart=${VR_BIN} --config ${VR_DIR}/server.config.yaml frontend
Restart=always
RestartSec=10
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
UNIT
    cat > /etc/systemd/system/velociraptor-client.service <<UNIT
[Unit]
Description=Velociraptor client (this Linux host)
After=velociraptor-server.service network-online.target
Wants=network-online.target
[Service]
ExecStart=${VR_BIN} --config ${VR_DIR}/client.config.yaml client
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable --now velociraptor-server.service
    systemctl enable --now velociraptor-client.service

    # 6. Publish the client config to SSM for the Windows host to read at provision time.
    # String (not SecureString): the instance role can PutParameter but lacks kms:Encrypt
    # on the SSM key, so SecureString fails AccessDenied. Acceptable here — the range is
    # disposable + network-isolated and the VR certs are ephemeral (regenerated each spin-up),
    # same rationale as the ES CA. client.config.yaml (~2.6KB) fits the SSM Standard tier.
    # The MCP api_client.yaml (~4.3KB) does NOT fit (>4096-char Standard-tier limit) and is
    # operator-only, so it is NOT stored as a param — `make vr-config` fetches it on demand
    # via SSM RunCommand (cat from this host) instead.
    log "publishing Velociraptor client config to SSM (/crowdsentinel-range/vr_client_config)"
    aws ssm put-parameter --name /crowdsentinel-range/vr_client_config --type String \
      --overwrite --value "$(cat "${VR_DIR}/client.config.yaml")" >/dev/null \
      || log "WARN: could not publish vr_client_config to SSM"
  )
}

# The range map reads this box's setup state here (range_tools/rangemap_watch.py): `ready` once
# this script has finished, `error.txt` when it failed. A run starts with neither.
READY_DIR="${READY_DIR:-/var/lib/crowdsentinel-range}"

on_setup_exit() {
  local rc=$?
  [ "${rc}" -eq 0 ] || printf 'install.sh failed (exit %s)\n' "${rc}" >"${READY_DIR}/error.txt"
}

mark_setup_started() {
  mkdir -p "${READY_DIR}"
  rm -f "${READY_DIR}/ready" "${READY_DIR}/error.txt"
  # An EXIT trap, not ERR: set -e failures inside functions end the script without an ERR trap
  # (no -E here), and the non-fatal Velociraptor step must not mark the box failed. Bash skips the
  # EXIT trap when a signal kills it (Run Command's timeout sends TERM), so those exit instead.
  trap on_setup_exit EXIT
  trap 'exit 143' TERM
  trap 'exit 130' INT
  trap 'exit 129' HUP
}

mark_setup_done() {
  date -u '+%Y-%m-%dT%H:%M:%SZ' >"${READY_DIR}/ready"
}

main() {
  require_root
  mark_setup_started
  configure_apt_net
  install_docker
  start_elasticsearch
  extract_ca
  install_auditd
  install_sysmon_linux
  install_beats
  configure_beats
  setup_and_start
  # Velociraptor server + local Linux client (after ES/Beats so it's last; never fatal).
  # Relax errexit ONLY around the call and capture its status, instead of `|| log WARN`.
  # Bash IGNORES `set -e` throughout a function (and its nested subshells) when the function
  # runs in a `||`/`if`/`!` context — which would silently defeat setup_velociraptor's own
  # internal fail-fast subshell. A plain call with set +e / capture rc / set -e keeps that
  # fail-fast working while still treating a VR failure as non-fatal to the overall deploy.
  set +e
  setup_velociraptor
  vr_rc=$?
  set -e
  [ "${vr_rc}" -eq 0 ] || log "WARN: Velociraptor setup failed (non-fatal); endpoint tools unavailable"
  # Benign baseline activity — last, so ES + Beats + Sysmon are already collecting when it starts.
  # Best-effort: never fail the deploy over the noise generator.
  # install_human DISABLED for now: pyhuman/Chrome overloads a t3.medium alongside ES+Beats+
  # Sysmon+ART (memory pressure -> SSM ipc timeout / wedge). Re-enable once right-sized to
  # t3.large (plan §14) or run it standalone. Kept in the repo; just not invoked at spin-up.
  # install_human || log "WARN: human (pyhuman) setup failed (non-fatal)"
  verify_killchain || log "WARN: kill-chain bundle check failed (non-fatal); 'make attack' won't work until fixed"
  mark_setup_done
}

main "$@"
