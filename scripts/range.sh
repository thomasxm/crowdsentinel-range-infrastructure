#!/usr/bin/env bash
# Operator entrypoint for the crowdsentinel-range.
#   range.sh up [--hide-ip]    -> apply (Linux SIEM + Windows range box) + provision both hosts.
#                                 FAIL-SAFE: any failure auto-destroys to avoid orphaned billing.
#                                 Set KEEP_ON_FAIL=1 to keep resources up for debugging.
#                                 --hide-ip (or HIDE_IP=1) masks the operator public IP in the
#                                 apply OUTPUT only (the SG lock still uses the real /32).
#   range.sh provision         -> (re-)provision the Linux SIEM only
#   range.sh provision-windows -> (re-)provision the Windows range box only
#   range.sh connect           -> SSM port-forward localhost:$RANGE_LPORT -> range ES
#   range.sh seed FILE         -> plant a CEF dataset into ES via the tunnel (default ssh.cef)
#   range.sh ingest-evtx [DIR] -> ingest sbousseaden EVTX samples -> evtx-attack-samples
#   range.sh attack            -> run the Linux ATT&CK kill-chain
#   range.sh attack-windows    -> ingest EVTX samples + run ART + PurpleSharp on the Windows range box
#   range.sh espw              -> print the ES password (from SSM)
#   range.sh destroy           -> tear everything down (the posture network domain too, if deployed)
#   range.sh posture-up|posture-provision|posture-pin|posture-connect|posture-disconnect|
#            posture-plant|posture-status|posture-down -> the posture network domain
#            (scripts/posture_network_domain.sh; the local Linux box: scripts/posture_local_linux.sh)
#
# RANGE_LPORT (default 19200): local port for the ES tunnel.
#   Use 19200 (not 9200) when a local Elasticsearch is already bound to 9200.
# RANGE_VPC_CIDR (default 10.50.0.0/16) and POSTURE_VPC_CIDR (default 10.60.0.0/16): the address
#   ranges of a new range VPC and a new posture network domain VPC (README "Address ranges"). A
#   VPC that is up keeps its own range. A private /16 to /20 each, not overlapping; checked
#   before anything is deployed, and again by Terraform. Teardown never needs them.
set -euo pipefail

REGION="${AWS_REGION:-eu-west-2}"
# Local port for the SSM ES tunnel. Default 19200 — avoids conflict with a local ES on 9200.
RANGE_LPORT="${RANGE_LPORT:-19200}"
RANGE_VPC_CIDR="${RANGE_VPC_CIDR:-}"
POSTURE_VPC_CIDR="${POSTURE_VPC_CIDR:-}"
RANGE_VPC_CIDR_DEFAULT="10.50.0.0/16"
POSTURE_VPC_CIDR_DEFAULT="10.60.0.0/16"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TFDIR="${HERE}/../terraform"
# EVTX attack samples (EVTX_DIR, EVTX_SAMPLES_URL, EVTX_SAMPLES_COMMIT, resolve_evtx_dir)
# shellcheck source=SCRIPTDIR/evtx_samples.sh
. "${HERE}/evtx_samples.sh"
# Where the CrowdSentinel MCP server checkout is (find_cs_repo)
# shellcheck source=SCRIPTDIR/cs_repo.sh
. "${HERE}/cs_repo.sh"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
ROLE_ARN="arn:aws:iam::${ACCOUNT}:role/crowdsentinel-range-operator"
export AWS_DEFAULT_REGION="${REGION}"

tf() { terraform -chdir="${TFDIR}" "$@"; }

# Remote S3 backend (created once by bootstrap/state-backend/create-state-bucket.sh).
# Partial backend config is injected here so nothing account-specific is hardcoded in HCL.
# use_lockfile gives native S3 locking (Terraform >= 1.10) — no DynamoDB table.
# TF_STATE_BUCKET names another bucket (when the default name is taken by another account).
STATE_BUCKET="${TF_STATE_BUCKET:-crowdsentinel-range-tfstate-${ACCOUNT}}"
RANGE_STATE_KEY="range/terraform.tfstate" # the backend key, also read by vpc_ranges.sh

# The state bucket must belong to this account before any state goes in or comes out of it: the
# default name is predictable (account ids are not secret), so another account could create it
# first and grant this one access, and the state holds the generated Elasticsearch password.
require_own_state_bucket() {
  aws s3api head-bucket --bucket "${STATE_BUCKET}" --expected-bucket-owner "${ACCOUNT}" >/dev/null 2>&1 && return 0
  if aws s3api head-bucket --bucket "${STATE_BUCKET}" >/dev/null 2>&1; then
    log "ERROR: state bucket ${STATE_BUCKET} belongs to another account; refusing to use it (set TF_STATE_BUCKET to a bucket this account owns)"
  else
    log "ERROR: state bucket ${STATE_BUCKET} not found or not readable; run 'make state-backend' (or set TF_STATE_BUCKET)"
  fi
  return 1
}

tf_init() {
  require_own_state_bucket || return 1
  tf init -input=false \
    -backend-config="bucket=${STATE_BUCKET}" \
    -backend-config="key=${RANGE_STATE_KEY}" \
    -backend-config="region=${REGION}" \
    -backend-config="encrypt=true" \
    -backend-config="use_lockfile=true"
}
log() { printf '[range] %s\n' "$*" >&2; }

# Posture network domain commands (a separate stack and state; see the file's header).
# shellcheck source=SCRIPTDIR/vpc_ranges.sh
. "${HERE}/vpc_ranges.sh"
# shellcheck source=SCRIPTDIR/posture_network_domain.sh
. "${HERE}/posture_network_domain.sh"

detect_ip() {
  local ip
  ip="$(curl -sf https://checkip.amazonaws.com || true)"
  [ -n "${ip}" ] || { echo "FAIL CLOSED: operator IP detection failed" >&2; exit 1; }
  printf '%s/32' "${ip}"
}

espw() { aws ssm get-parameter --name /crowdsentinel-range/es_password --with-decryption --query Parameter.Value --output text; }

wait_ssm_online() {
  local id="$1"
  log "waiting for SSM to register ${id}"
  for _ in $(seq 1 60); do
    [ "$(aws ssm describe-instance-information --filters "Key=InstanceIds,Values=${id}" --query 'InstanceInformationList[0].PingStatus' --output text 2>/dev/null || echo None)" = "Online" ] && return 0
    sleep 10
  done
  echo "${id} never registered with SSM" >&2; return 1
}

run_and_wait() {
  # params is a full --parameters value (JSON, e.g. '{"commands":["..."]}'); tries: 10 s polls
  # (default 180 = 30 min; a domain controller's promotion and reboot take longer).
  local id="$1" doc="$2" params="$3" tries="${4:-180}" cid status
  cid="$(aws ssm send-command --instance-ids "${id}" --document-name "${doc}" \
          --parameters "${params}" --query Command.CommandId --output text)"
  log "command ${cid} dispatched to ${id}; provisioning takes several minutes…"
  for _ in $(seq 1 "${tries}"); do
    status="$(aws ssm get-command-invocation --command-id "${cid}" --instance-id "${id}" --query Status --output text 2>/dev/null || echo Pending)"
    case "${status}" in
      Success) log "${id} -> Success"; return 0 ;;
      Failed|Cancelled|TimedOut) log "${id} -> ${status}"; aws ssm get-command-invocation --command-id "${cid}" --instance-id "${id}" --query StandardErrorContent --output text; return 1 ;;
    esac
    sleep 10
  done
  log "${id} -> timeout"; return 1
}

# Dispatch an SSM command, wait, and PRINT its stdout (run_and_wait only surfaces
# stderr on failure). Used by attack-cleanup so the operator sees what was removed.
# $1=instance-id  $2=document-name  $3=--parameters JSON
ssm_run_print() {
  local id="$1" doc="$2" params="$3" cid status
  cid="$(aws ssm send-command --instance-ids "${id}" --document-name "${doc}" \
          --parameters "${params}" --query Command.CommandId --output text)" || return 1
  for _ in $(seq 1 60); do
    status="$(aws ssm get-command-invocation --command-id "${cid}" --instance-id "${id}" --query Status --output text 2>/dev/null || echo Pending)"
    case "${status}" in Success|Failed|Cancelled|TimedOut) break ;; esac
    sleep 5
  done
  aws ssm get-command-invocation --command-id "${cid}" --instance-id "${id}" --query StandardOutputContent --output text
  [ "${status}" = Success ] || { aws ssm get-command-invocation --command-id "${cid}" --instance-id "${id}" --query StandardErrorContent --output text >&2; return 1; }
}

# JSON-encode a single command string into an SSM --parameters value (handles the
# brace/quote/backslash escaping the shorthand parser chokes on).
ssm_params() { CMD="$1" python3 -c 'import json,os;print(json.dumps({"commands":[os.environ["CMD"]]}))'; }

# Fail-safe deploy: apply + provision as ONE command. If either step fails, the EXIT
# trap tears the partial deployment back down so nothing is orphaned and billing — unless
# KEEP_ON_FAIL=1, which leaves it up for debugging. Success disarms the trap.
DEPLOY_OK=0
on_up_exit() {
  local rc=$?
  trap - EXIT
  [ "${DEPLOY_OK}" = 1 ] && return 0
  if [ "${KEEP_ON_FAIL:-0}" = 1 ]; then
    log "FAILED (rc=${rc}). KEEP_ON_FAIL=1 — leaving resources up. Inspect, then:  make destroy"
    return "${rc}"
  fi
  log "FAILED (rc=${rc}). Auto-cleaning up the partial deployment to avoid orphaned billing…"
  range_destroy || log "WARN: cleanup did not complete cleanly — run 'make destroy' and verify in the console."
  return "${rc}"
}

# Auto-seed a CEF SSH dataset (SEED_DATA=/path/ssh.cef -> cef-ssh) at the end of spin-up; skipped
# when SEED_DATA names no file. Best-effort: it must never fail the deploy (the fail-safe trap is
# already disarmed before this runs). Opens a temporary tunnel if one isn't up, and tears down only
# the tunnel it opened.
auto_seed() {
  local file="${SEED_DATA:-}"
  if [ -z "${file}" ]; then
    log "auto-seed: SEED_DATA not set; skipping cef-ssh (set SEED_DATA=/path/ssh.cef, or run 'make seed FILE=...')"
    return 0
  fi
  if [ ! -f "${file}" ]; then
    log "auto-seed: SEED_DATA file not found at ${file}; skipping cef-ssh"
    return 0
  fi
  local siem opened=0 lp
  siem="$(tf output -raw siem_linux_instance_id)"
  if ! curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null; then
    log "auto-seed: opening a temporary tunnel"
    aws ssm start-session --target "${siem}" --document-name AWS-StartPortForwardingSession \
      --parameters "{\"portNumber\":[\"9200\"],\"localPortNumber\":[\"${RANGE_LPORT}\"]}" >/dev/null 2>&1 &
    opened=1
    for _ in $(seq 1 30); do curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null && break; sleep 1; done
  fi
  if curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null; then
    log "auto-seed: planting ${file} -> cef-ssh"
    ELASTICSEARCH_HOSTS="https://localhost:${RANGE_LPORT}" ELASTICSEARCH_USERNAME=elastic VERIFY_CERTS=false \
      ELASTICSEARCH_PASSWORD="$(espw)" \
      python3 "${HERE}/../provisioning/seed/ingest_cef.py" --file "${file}" --index cef-ssh \
      || log "auto-seed: ingest reported errors (range is up; re-run 'make seed')"
  else
    log "auto-seed: ES not reachable; skipping (run 'make seed' later)"
  fi
  if [ "${opened}" = 1 ]; then   # tear down only the tunnel WE opened (kill the listener pid)
    lp="$(ss -ltnpH 2>/dev/null | awk -v p="127.0.0.1:${RANGE_LPORT}" '$4==p' | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2)" || lp=""
    [ -n "${lp}" ] && kill -9 "${lp}" 2>/dev/null || true
  fi
}

# Run evtx_bulk_ingest.py against the range ES.  Opens a temporary tunnel if needed.
# $1 = resolved EVTX directory.  Returns non-zero if ES unreachable.
run_evtx_ingest() {
  local dir="$1" siem opened=0 ssm_pid="" pw
  siem="$(tf output -raw siem_linux_instance_id)"
  if ! curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null; then
    # Refuse to proceed if a non-ES process already owns the port — killing it would be wrong.
    if ss -tlnpH 2>/dev/null | awk -v p="127.0.0.1:${RANGE_LPORT}" '$4==p' | grep -q .; then
      log "evtx-ingest: port ${RANGE_LPORT} is occupied but ES is not responding; aborting (use a different RANGE_LPORT or stop the conflicting process)"
      return 1
    fi
    log "evtx-ingest: opening a temporary tunnel"
    aws ssm start-session --target "${siem}" --document-name AWS-StartPortForwardingSession \
      --parameters "{\"portNumber\":[\"9200\"],\"localPortNumber\":[\"${RANGE_LPORT}\"]}" >/dev/null 2>&1 &
    ssm_pid=$!   # capture the exact PID we launched — never kill by port lookup
    opened=1
    for _ in $(seq 1 30); do curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null && break; sleep 1; done
  fi
  if ! curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null; then
    log "evtx-ingest: ES not reachable on localhost:${RANGE_LPORT}; is 'make connect' running?"
    [ "${opened}" = 1 ] && [ -n "${ssm_pid}" ] && kill "${ssm_pid}" 2>/dev/null || true
    return 1
  fi
  # errexit (set -euo pipefail) would abort BEFORE the tunnel teardown below if espw
  # or the ingester exits nonzero, leaking the temporary SSM session. Capture status
  # WITHOUT tripping errexit so cleanup always runs on failures too (review P3).
  local rc=0
  pw="$(espw)" || rc=$?
  if [ "${rc}" -eq 0 ]; then
    log "evtx-ingest: ingesting ${dir} -> evtx-attack-samples (~37k events)"
    uv run --project "${HERE}/.." python "${HERE}/../scripts/evtx_bulk_ingest.py" \
      --evtx-dir "${dir}" \
      --es-host "https://localhost:${RANGE_LPORT}" \
      --es-user elastic \
      --es-password "${pw}" \
      --es-ca-verify false \
      --index evtx-attack-samples || rc=$?
  fi
  [ "${opened}" = 1 ] && [ -n "${ssm_pid}" ] && kill "${ssm_pid}" 2>/dev/null || true
  return "${rc}"
}

# Best-effort EVTX ingest at the end of make up. Never fails the deploy.
auto_ingest_evtx() {
  local dir
  dir="$(resolve_evtx_dir 2>/dev/null)" || { log "evtx-ingest: skipped (run 'make attack-windows' to retry)"; return 0; }
  run_evtx_ingest "${dir}" || log "evtx-ingest: errors (run 'make attack-windows' to retry)"
}

cmd_ingest_evtx() {
  local dir
  dir="$(resolve_evtx_dir "${1:-}")" || exit 1
  local siem pw
  siem="$(tf output -raw siem_linux_instance_id 2>/dev/null)" \
    || { echo "no range deployed — run 'make up' first" >&2; exit 1; }
  pw="$(espw)"
  log "ingesting ${dir} -> evtx-attack-samples"
  uv run --project "${HERE}/.." python "${HERE}/../scripts/evtx_bulk_ingest.py" \
    --evtx-dir "${dir}" \
    --es-host "https://localhost:${RANGE_LPORT}" \
    --es-user elastic \
    --es-password "${pw}" \
    --es-ca-verify false \
    --index evtx-attack-samples
}

cmd_ingest_datasets() {
  # Ingest the pinned OTRF Security-Datasets (Mordor) into securitydatasets-*.
  # Like evtx, opens a temporary tunnel if the ES port isn't already forwarded.
  local siem pw opened=0 ssm_pid=""
  siem="$(tf output -raw siem_linux_instance_id 2>/dev/null)" \
    || { echo "no range deployed — run 'make up' first" >&2; exit 1; }
  if ! curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null; then
    if ss -tlnpH 2>/dev/null | awk -v p="127.0.0.1:${RANGE_LPORT}" '$4==p' | grep -q .; then
      log "ingest-datasets: port ${RANGE_LPORT} occupied but ES not responding; aborting"
      exit 1
    fi
    log "ingest-datasets: opening a temporary tunnel"
    aws ssm start-session --target "${siem}" --document-name AWS-StartPortForwardingSession \
      --parameters "{\"portNumber\":[\"9200\"],\"localPortNumber\":[\"${RANGE_LPORT}\"]}" >/dev/null 2>&1 &
    ssm_pid=$!; opened=1
    for _ in $(seq 1 30); do curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null && break; sleep 1; done
  fi
  # errexit (set -euo pipefail, top of file) would otherwise abort BEFORE the tunnel
  # teardown below if espw or the ingester exits nonzero — leaking the temporary SSM
  # session we opened. Capture status WITHOUT tripping errexit (`|| rc=$?`) so the
  # cleanup always runs on failures too (review P3).
  local rc=0
  pw="$(espw)" || rc=$?
  if [ "${rc}" -eq 0 ]; then
    # Timeline spread is ON BY DEFAULT (REBASE_WINDOW days, default 60) so EVERY fresh
    # range gets a lived-in timeline automatically — no manual flag, not a one-off.
    # It anchors to the attack end (.runs/attack-*.json); if no attack has run yet we
    # skip the spread (rather than fail) and ingest original timestamps. REBASE_WINDOW=0
    # opts out entirely.
    local rebase_win="${REBASE_WINDOW:-60}"
    local rebase_args=()
    if [ "${rebase_win}" != "0" ]; then
      if ls "${HERE}/../.runs/"attack-*.json >/dev/null 2>&1; then
        rebase_args=(--rebase-window "${rebase_win}")
      else
        log "ingest-datasets: no attack manifest yet — ingesting WITHOUT timeline spread; run 'make attack'/'make attack-windows' first, then re-run for a lived-in timeline"
      fi
    fi
    log "ingest-datasets: ingesting OTRF Security-Datasets -> securitydatasets-mordor"
    uv run --project "${HERE}/.." python "${HERE}/../scripts/ingest_security_datasets.py" \
      --es-host "https://localhost:${RANGE_LPORT}" \
      --es-user elastic \
      --es-password "${pw}" \
      --es-ca-verify false \
      --index securitydatasets-mordor "${rebase_args[@]}" || rc=$?
  fi
  [ "${opened}" = 1 ] && [ -n "${ssm_pid}" ] && kill "${ssm_pid}" 2>/dev/null || true
  return "${rc}"
}

cmd_up() {
  # `range.sh up --hide-ip` (or HIDE_IP=1) redacts the operator public IP from the apply
  # OUTPUT only — handy for demos/screenshots. The security-group ingress lock still uses
  # the real /32; only the console text is masked.
  local hide_ip="${HIDE_IP:-0}" cidr ip esc
  [ "${1:-}" = "--hide-ip" ] && hide_ip=1
  cidr="$(detect_ip)"; ip="${cidr%/32}"; esc="${ip//./\\.}"
  if [ "${hide_ip}" = 1 ]; then
    log "deploying range in ${REGION} as ${ROLE_ARN} (operator IP masked in output)"
  else
    log "deploying range (Linux SIEM + Windows range box) in ${REGION} as ${ROLE_ARN}"
  fi
  vpc_cidrs_resolve || return 1 # before the fail-safe: a refused range must never tear down a running range
  log "address ranges: range VPC ${VPC_RANGE_CIDR}, posture network domain VPC ${VPC_POSTURE_CIDR}"
  trap on_up_exit EXIT
  TF_VAR_operator_role_arn="${ROLE_ARN}" tf_init >/dev/null
  if [ "${hide_ip}" = 1 ]; then
    # pipefail (set -o pipefail, top of file) keeps the tf apply exit code, so the
    # fail-safe auto-destroy trap still fires on a failed apply.
    TF_VAR_operator_role_arn="${ROLE_ARN}" tf apply -auto-approve -input=false \
      -var="region=${REGION}" -var="operator_cidr=${cidr}" \
      -var="vpc_cidr=${VPC_RANGE_CIDR}" -var="posture_vpc_cidr=${VPC_POSTURE_CIDR}" 2>&1 \
      | sed -E "s/${esc}/xxx.xxx.xxx.xxx/g"
  else
    TF_VAR_operator_role_arn="${ROLE_ARN}" tf apply -auto-approve -input=false \
      -var="region=${REGION}" -var="operator_cidr=${cidr}" \
      -var="vpc_cidr=${VPC_RANGE_CIDR}" -var="posture_vpc_cidr=${VPC_POSTURE_CIDR}"
  fi
  # Linux MUST provision first: starts ES, extracts CA, publishes CA to SSM.
  # Windows reads the CA from SSM during its own provisioning step.
  cmd_provision
  cmd_provision_windows
  DEPLOY_OK=1
  trap - EXIT
  auto_seed || log "auto-seed skipped/failed — range is up; run 'make seed' to plant data"
  auto_ingest_evtx || log "evtx-ingest skipped/failed — run 'make ingest-evtx' to retry"
  log "done. Linux + Windows range is up. Next:  make connect   (then, in another shell)  make uat"
}

cmd_provision() {
  local siem bucket cmd params
  siem="$(tf output -raw siem_linux_instance_id)"
  bucket="$(tf output -raw artifact_bucket)"
  wait_ssm_online "${siem}"
  log "provisioning ES + Beats on ${siem}"
  # shellcheck disable=SC2016  # the $(...) inside the single quotes is evaluated
  # ON THE HOST by SSM, not locally.
  cmd='set -e; export AWS_DEFAULT_REGION='"${REGION}"'; command -v aws >/dev/null 2>&1 || { apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y awscli; }; aws s3 cp s3://'"${bucket}"'/provisioning /opt/range --recursive; chmod +x /opt/range/linux/install.sh; ES_PASSWORD="$(aws ssm get-parameter --name /crowdsentinel-range/es_password --with-decryption --query Parameter.Value --output text)" bash /opt/range/linux/install.sh'
  # Pass --parameters as JSON: the shorthand "commands=..." parser treats { } , as
  # structural and chokes on the brace group above. json.dumps handles all escaping.
  params="$(CMD="${cmd}" python3 -c 'import json,os;print(json.dumps({"commands":[os.environ["CMD"]]}))')"
  run_and_wait "${siem}" AWS-RunShellScript "${params}"
}

cmd_connect() {
  local siem; siem="$(tf output -raw siem_linux_instance_id)"
  log "tunnel localhost:${RANGE_LPORT} -> ${siem} ES (Ctrl-C to close)"
  log "in another shell:  export ELASTICSEARCH_HOSTS=https://localhost:${RANGE_LPORT} ELASTICSEARCH_USERNAME=elastic VERIFY_CERTS=false ELASTICSEARCH_PASSWORD=\$(./scripts/range.sh espw)"
  aws ssm start-session --target "${siem}" --document-name AWS-StartPortForwardingSession \
    --parameters "{\"portNumber\":[\"9200\"],\"localPortNumber\":[\"${RANGE_LPORT}\"]}"
}

cmd_seed() {
  local file="${1:-${SEED_DATA:-}}"
  [ -n "${file}" ] || { echo "name the CEF file: make seed FILE=/path/to/ssh.cef" >&2; exit 1; }
  [ -f "${file}" ] || { echo "dataset not found: ${file}" >&2; exit 1; }
  log "planting ${file} into ES (via the tunnel on localhost:${RANGE_LPORT})"
  ELASTICSEARCH_HOSTS=https://localhost:${RANGE_LPORT} ELASTICSEARCH_USERNAME=elastic VERIFY_CERTS=false \
    ELASTICSEARCH_PASSWORD="$(espw)" \
    python3 "${HERE}/../provisioning/seed/ingest_cef.py" --file "${file}" --index cef-ssh
}

cmd_provision_windows() {
  local win bucket siem_ip es_host cmd params
  win="$(tf output -raw windows_instance_id 2>/dev/null || echo null)"
  if [ "${win}" = "null" ] || [ -z "${win}" ]; then
    log "Windows host not in terraform state; skipping Windows provisioning"
    return 0
  fi
  bucket="$(tf output -raw artifact_bucket)"
  siem_ip="$(tf output -raw siem_linux_private_ip)"
  es_host="https://${siem_ip}:9200"
  wait_ssm_online "${win}"
  log "provisioning Windows host ${win}: Sysmon + Winlogbeat (modules) -> ES at ${siem_ip}"
  # Download the provisioning bundle from S3 then run bootstrap.ps1.
  # The pinned Windows_Server-2022-Full-Base AMI ships AWS Tools for PowerShell
  # (AWSPowerShell) but NOT the `aws` CLI, so we use Read-S3Object (instance role grants
  # S3 read). ErrorActionPreference=Stop + `exit $LASTEXITCODE` make a real failure surface
  # as SSM 'Failed' instead of the old silent no-op that left the host un-provisioned.
  cmd="\$ErrorActionPreference='Stop'; \$env:AWS_DEFAULT_REGION='${REGION}'; New-Item -ItemType Directory -Path C:\\range -Force | Out-Null; Read-S3Object -BucketName ${bucket} -KeyPrefix provisioning -Folder C:\\range -Region ${REGION} | Out-Null; if (-not (Test-Path 'C:\\range\\windows\\bootstrap.ps1')) { throw 'provisioning bundle copy failed (Read-S3Object)' }; powershell -ExecutionPolicy Bypass -File C:\\range\\windows\\bootstrap.ps1 -EsHost '${es_host}'; exit \$LASTEXITCODE"
  # shellcheck disable=SC2016
  params="$(CMD="${cmd}" python3 -c 'import json,os;print(json.dumps({"commands":[os.environ["CMD"]]}))')"
  run_and_wait "${win}" AWS-RunPowerShellScript "${params}"
}

# The artifact bucket is VERSIONED, so terraform cannot delete it while it holds objects
# ("BucketNotEmpty" — burned a destroy: every `make attack` re-uploads the profile
# kill-chains, each write leaving a new noncurrent version). Empty ALL versions + delete
# markers before `tf destroy`. The bucket is disposable, re-uploadable tooling, so this is
# safe. NON-FATAL: warn and continue on any hiccup so it never blocks the rest of teardown.
# (force_destroy=true is also set on the bucket for ranges created after that change; this
# script step additionally rescues ranges whose state predates it — like this one.)
empty_artifact_bucket() {
  local bucket
  bucket="$(tf output -raw artifact_bucket 2>/dev/null || true)"
  [ -n "${bucket}" ] || { log "no artifact_bucket output — skipping bucket empty"; return 0; }
  log "emptying artifact bucket ${bucket} (all versions) before destroy"
  python3 - "${bucket}" "${REGION}" <<'PY' || log "WARN: bucket empty step failed (continuing to destroy)"
import json, subprocess, sys

bucket, region = sys.argv[1], sys.argv[2]


def aws(*a):
    return subprocess.run(
        ["aws", "s3api", *a, "--bucket", bucket, "--region", region, "--output", "json"],
        capture_output=True, text=True,
    )


if aws("head-bucket").returncode != 0:
    print("bucket already gone — nothing to empty"); sys.exit(0)
total = 0
while True:
    r = aws("list-object-versions", "--max-items", "1000")
    if r.returncode != 0:
        sys.stderr.write(r.stderr); sys.exit(1)
    data = json.loads(r.stdout or "{}")
    objs = [{"Key": o["Key"], "VersionId": o["VersionId"]}
            for o in (data.get("Versions") or []) + (data.get("DeleteMarkers") or [])]
    if not objs:
        break
    d = aws("delete-objects", "--delete", json.dumps({"Objects": objs, "Quiet": True}))
    if d.returncode != 0:
        sys.stderr.write(d.stderr); sys.exit(1)
    total += len(objs)
print(f"emptied {total} versions/markers from {bucket}")
PY
}

cmd_destroy() {
  # The posture network domain is billed under the same Project tag: tear it down first, so the cost
  # guard below can only pass when everything is gone. A network domain problem never stops the range
  # teardown: the cost guard then reports what is left.
  cmd_posture_down || log "WARN: posture network domain teardown incomplete (the cost guard below shows what is left)"
  range_destroy
}

# The range alone (the fail-safe of `up` uses this: a failed range deploy never touches a network domain).
range_destroy() {
  log "destroying range in ${REGION}"
  # Ensure the S3 backend is initialized (no-op if already) so destroy works from a
  # fresh checkout too, reading state from the remote bucket.
  TF_VAR_operator_role_arn="${ROLE_ARN}" tf_init >/dev/null
  # A versioned bucket must be emptied first or `tf destroy` fails with BucketNotEmpty.
  empty_artifact_bucket
  # The address ranges are pinned to the defaults: a destroy removes what is in state whatever
  # they are, and a mistyped RANGE_VPC_CIDR or POSTURE_VPC_CIDR must never stop a teardown.
  TF_VAR_operator_role_arn="${ROLE_ARN}" tf destroy -auto-approve -input=false \
    -var="region=${REGION}" -var="operator_cidr=127.0.0.1/32" \
    -var="vpc_cidr=${RANGE_VPC_CIDR_DEFAULT}" -var="posture_vpc_cidr=${POSTURE_VPC_CIDR_DEFAULT}"

  # Cost guard: after teardown, verify ZERO billable range resources survive (queries
  # AWS directly, not tf state). Fails loudly so you never walk away assuming $0 wrongly.
  log "running cost guard — verifying \$0 footprint"
  # AWS deletes VPC endpoints asynchronously, a minute or so after terraform reports them destroyed:
  # an immediate check saw two "remain" that were already gone (2026-12-05). Check again before tripping.
  AWS_REGION="${REGION}" "${HERE}/cost-check.sh" || {
    log "cost guard: resources still listed; AWS finishes some deletions late — checking again in 90 s"
    sleep 90
    AWS_REGION="${REGION}" "${HERE}/cost-check.sh" || {
      log "COST GUARD TRIPPED — billable resources remain after destroy (see above)"
      return 1
    }
  }
}

# Record an attack-run manifest (.runs/attack-<host>.json) with the run WINDOW and the
# techniques the kill-chain actually executed. `make coverage` reads this so it scopes its
# search to THIS run's time window instead of all telemetry in the range (a prior attack
# could otherwise turn a technique "detected" — adversarial review finding).
write_run_manifest() {
  local host="$1" start="$2" end="$3" src_override="${4:-}" profile="${5:-}" techs_override="${6:-}" src techs out
  if [ -n "${techs_override}" ]; then
    # Explicit technique list — used for a Windows profile run, whose generated .ps1 is
    # deliberately scrub-clean (no ATT&CK ids to grep), so techniques come from the manifest.
    techs="$(printf '%s' "${techs_override}" | tr ',' '\n' | sort -u | paste -sd, -)"
  else
    case "$host" in
      linux)
        # The profile's generated .sh carries per-step ATT&CK markers in comments -> grep them.
        src="${src_override:-${HERE}/../provisioning/linux/attack/killchain.generated.sh}"
        techs="$(grep -oE 'T1[0-9]{3}(\.[0-9]{3})?' "$src" 2>/dev/null | sort -u | paste -sd, -)"
        ;;
      windows)
        # The default .ps1 is scrub-clean and the generator SOURCE also defines an EXTRA block of
        # profile-only techniques (e.g. T1548.002 fodhelper) that default_entries() excludes, so
        # grepping the whole file would falsely claim they ran. Scan the CHAIN block ONLY (the
        # default run set = default_entries() = CHAIN) — pure text, no interpreter/uv needed.
        src="${src_override:-${HERE}/../provisioning/windows/attack/generate-killchain-windows.py}"
        techs="$(awk '/^CHAIN = \[/{c=1} /^EXTRA = \[/{c=0} c' "$src" 2>/dev/null \
                 | grep -oE 'T1[0-9]{3}(\.[0-9]{3})?' | sort -u | paste -sd, -)"
        ;;
      *) return 0 ;;
    esac
  fi
  mkdir -p "${HERE}/../.runs"
  out="${HERE}/../.runs/attack-${host}.json"
  HOST="$host" START="$start" END="$end" TECHS="$techs" PROFILE="$profile" python3 -c '
import json, os
techs = [t for t in os.environ["TECHS"].split(",") if t]
doc = {"host": os.environ["HOST"], "start": os.environ["START"],
       "end": os.environ["END"], "techniques": techs}
if os.environ.get("PROFILE"):
    doc["profile"] = os.environ["PROFILE"]
print(json.dumps(doc, indent=2))' > "$out"
  log "run manifest -> ${out} (${start} .. ${end}; $(printf '%s' "$techs" | tr ',' '\n' | grep -c .) techniques${profile:+; profile=${profile}})"
}

# ── APT-profile selector (design 2026-07-18-apt-profile-emulation-design.md) ──
# Resolve APT=<slug> to its manifest under scenarios/apt/; FAIL CLOSED (list known
# profiles) on an unknown slug so a typo never silently runs the full default chain.
resolve_apt_manifest() {
  local slug="$1" f s
  local matches=()
  # Match the manifest's own `slug:` field EXACTLY — a prefix glob like `${slug}*.yml` lets an
  # abbreviation such as APT=apt match apt29 AND apt41 and silently run the first. Fail closed
  # unless exactly one profile declares this slug.
  for f in "${HERE}/../scenarios/apt/"*.yml; do
    [ -f "${f}" ] || continue
    s="$(grep -oE '^slug:[[:space:]]*[a-z0-9-]+' "${f}" | awk '{print $2}')"
    [ "${s}" = "${slug}" ] && matches+=("${f}")
  done
  if [ "${#matches[@]}" -eq 1 ]; then
    printf '%s\n' "${matches[0]}"
    return 0
  fi
  log "ERROR: APT profile '${slug}' matched ${#matches[@]} manifests (need exactly 1). Known profiles:"
  for f in "${HERE}/../scenarios/apt/"*.yml; do
    [ -f "${f}" ] || continue
    s="$(grep -oE '^slug:[[:space:]]*[a-z0-9-]+' "${f}" | awk '{print $2}')"
    [ -n "${s}" ] && log "  - ${s}  ($(basename "${f}"))"
  done
  return 1
}

# Generate the profile's kill-chain file off-range (operator has network; the box never
# regenerates). Idempotent: reuse a committed/pre-generated file if present.
ensure_linux_profile_file() {
  local manifest="$1" slug="$2" out
  out="${HERE}/../provisioning/linux/attack/killchain.${slug}.generated.sh"
  if [ ! -f "${out}" ]; then
    log "generating profile kill-chain for '${slug}' (off-range; fetches pinned ART)…"
    uv run --with pyyaml python "${HERE}/../provisioning/linux/attack/generate-killchain.py" \
      --profile "${manifest}" --out "${out}" || { log "ERROR: profile generation failed for ${slug}"; return 1; }
  fi
  printf '%s\n' "${out}"
}

# Build the SSM host command for the Linux kill-chain. PURE (no AWS calls) so it is
# unit-testable offline. For a profile it (a) unconditionally re-syncs the specific profile
# file and (b) runs run-killchain.sh with KC_GENERATED pointed at it — fixing the delivery
# bug where the old self-heal only re-synced the runner IF MISSING and ran it bare.
build_linux_attack_cmd() {
  local mode="$1" bucket="$2" region="$3" prof_slug="$4" heal sync kc_env
  heal="[ -f /opt/range/linux/attack/run-killchain.sh ] || { aws s3 cp s3://${bucket}/provisioning/linux/attack /opt/range/linux/attack --recursive >/dev/null && chmod +x /opt/range/linux/attack/run-killchain.sh; }"
  sync=""; kc_env=""
  if [ -n "${prof_slug}" ]; then
    sync=" aws s3 cp s3://${bucket}/provisioning/linux/attack/killchain.${prof_slug}.generated.sh /opt/range/linux/attack/killchain.${prof_slug}.generated.sh >/dev/null;"
    kc_env="KC_GENERATED=/opt/range/linux/attack/killchain.${prof_slug}.generated.sh "
  fi
  printf '%s' "export AWS_DEFAULT_REGION=${region}; ${heal};${sync} ${kc_env}bash /opt/range/linux/attack/run-killchain.sh ${mode}"
}

# Generate the Windows profile kill-chain off-range (operator has network; the box never
# regenerates). Idempotent: reuse a committed/pre-generated file if present.
ensure_windows_profile_file() {
  local manifest="$1" slug="$2" out
  out="${HERE}/../provisioning/windows/attack/windows-killchain.${slug}.generated.ps1"
  if [ ! -f "${out}" ]; then
    log "generating Windows profile kill-chain for '${slug}' (off-range; fetches pinned ART)…"
    uv run --with pyyaml python "${HERE}/../provisioning/windows/attack/generate-killchain-windows.py" \
      --profile "${manifest}" --out "${out}" || { log "ERROR: Windows profile generation failed for ${slug}"; return 1; }
  fi
  printf '%s\n' "${out}"
}

# Extract a comma-separated technique list from a profile manifest for one host, restricted to
# the given tool(s). The Windows .ps1 is scrub-clean, so the run manifest + PurpleSharp arg both
# derive their technique lists from the YAML here, not from the generated file.
profile_host_techniques() {
  local manifest="$1" host="$2" tools="$3"
  # uv run (not bare python3): PyYAML is a project dependency and a fresh uv-only install has no
  # system PyYAML, so `import yaml` under /usr/bin/python3 would abort every Windows profile run.
  APT_MANIFEST="${manifest}" HOSTF="${host}" TOOLS="${tools}" uv run --with pyyaml python -c '
import os, yaml
d = yaml.safe_load(open(os.environ["APT_MANIFEST"]))
host = os.environ["HOSTF"]
tools = set(os.environ["TOOLS"].split(","))
techs = [
    s["technique"]
    for s in (d.get("kill_chain", []) or [])
    if s.get("tool", "art") in tools
    and not s.get("gated")
    and s.get("host") == host
    and "technique" in s
]
# de-dup, preserve order
seen = []
for t in techs:
    if t not in seen:
        seen.append(t)
print(",".join(seen))'
}

# Build the SSM host command for the Windows kill-chain. PURE (no AWS calls) so it is
# unit-testable offline. For a profile it unconditionally fetches the specific profile .ps1
# (fixing the same delivery bug as Linux) and runs attack-tools.ps1 with -KillChainFile +
# -Techniques; empty psharp_csv skips PurpleSharp so the run stays "only this adversary".
build_windows_attack_cmd() {
  local bucket="$1" region="$2" prof_slug="$3" psharp_csv="$4" heal fetch_profile extra
  heal="if (-not (Test-Path 'C:\\range\\windows\\attack-tools.ps1')) { Read-S3Object -BucketName ${bucket} -KeyPrefix provisioning/windows -Folder C:\\range\\windows -Region ${region} | Out-Null }"
  fetch_profile=""
  extra=""
  if [ -n "${prof_slug}" ]; then
    fetch_profile="; Read-S3Object -BucketName ${bucket} -Key provisioning/windows/attack/windows-killchain.${prof_slug}.generated.ps1 -File C:\\range\\windows\\attack\\windows-killchain.${prof_slug}.generated.ps1 -Region ${region} | Out-Null"
    # PurpleSharp: pass the comma list, or -SkipPurpleSharp when the profile declares none.
    # (An empty -Techniques '' is unusable: Windows PowerShell 5.1 drops empty-string -File args.)
    if [ -n "${psharp_csv}" ]; then
      extra=" -KillChainFile 'C:\\range\\windows\\attack\\windows-killchain.${prof_slug}.generated.ps1' -Techniques '${psharp_csv}'"
    else
      extra=" -KillChainFile 'C:\\range\\windows\\attack\\windows-killchain.${prof_slug}.generated.ps1' -SkipPurpleSharp"
    fi
  fi
  printf '%s' "\$ErrorActionPreference='Stop'; ${heal}${fetch_profile}; powershell -ExecutionPolicy Bypass -File C:\\range\\windows\\attack-tools.ps1 -RunScenario${extra}; exit \$LASTEXITCODE"
}

# Run the Tier-1 ATT&CK kill-chain on the box (pinned, verified-safe bash atomics — see
# run-killchain.sh / killchain.generated.sh). The curated chain runs in ~1-2 min, so a single
# synchronous SSM RunCommand is reliable; we poll for completion and print the per-stage output.
#   range.sh attack          -> run the curated chain
#   range.sh attack cleanup  -> revert the atomics
cmd_attack() {
  local mode="${1:-run}" siem cid status params cmd bucket run_start kc_out atk_start atk_end
  local apt="${APT:-}" manifest="" profile_file="" prof_slug=""
  siem="$(tf output -raw siem_linux_instance_id)"
  bucket="$(tf output -raw artifact_bucket)"
  # APT=<slug> fires ONE adversary profile (subset of the pinned chain) instead of the full
  # chain; empty APT keeps the current full-chain behaviour, unchanged.
  if [ -n "${apt}" ]; then
    manifest="$(resolve_apt_manifest "${apt}")" || return 1
    prof_slug="${apt}"
    profile_file="$(ensure_linux_profile_file "${manifest}" "${prof_slug}")" || return 1
    aws s3 cp "${profile_file}" \
      "s3://${bucket}/provisioning/linux/attack/killchain.${prof_slug}.generated.sh" >/dev/null
    log "profile: ${prof_slug} ($(basename "${manifest}")) — Linux leg"
  fi
  wait_ssm_online "${siem}"
  # Window START = box ready + about to dispatch (tightened, review round 2 #3): capturing it at
  # function entry inflated the DWELL window with tf/profile/S3/SSM-registration time, skewing
  # step_windows phase slices. (The END stays post-scrub for coverage's Beats-lag scope; a fully
  # precise DWELL window from the box-side kill-chain timestamps is a tracked follow-up.)
  run_start="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  log "running ATT&CK kill-chain (${mode}) on ${siem}${apt:+ [profile=${prof_slug}]}; telemetry -> auditbeat/sysmon/filebeat"
  cmd="$(build_linux_attack_cmd "${mode}" "${bucket}" "${REGION}" "${prof_slug}")"
  params="$(CMD="${cmd}" python3 -c 'import json,os;print(json.dumps({"commands":[os.environ["CMD"]]}))')"
  cid="$(aws ssm send-command --instance-ids "${siem}" --document-name AWS-RunShellScript \
          --parameters "${params}" --query Command.CommandId --output text)"
  log "command ${cid} dispatched; curated chain runs in ~1-2 min…"
  status=Pending
  for _ in $(seq 1 90); do   # up to ~7.5 min — ample for the curated chain
    status="$(aws ssm get-command-invocation --command-id "${cid}" --instance-id "${siem}" --query Status --output text 2>/dev/null || echo Pending)"
    case "${status}" in
      Success) break ;;
      Failed|Cancelled|TimedOut)
        log "${siem} -> ${status}"
        aws ssm get-command-invocation --command-id "${cid}" --instance-id "${siem}" --query StandardErrorContent --output text
        return 1 ;;
    esac
    sleep 5
  done
  # Per-stage chain output (SSM caps inline output, so it may be truncated — the full log is
  # also on the box at the command's S3/console output).
  # Capture the chain output (still printed) to extract the box-side kill-chain window
  # ("run starting/complete (HH:MM:SSZ)") for precise DWELL phasing. Extraction is BEST-EFFORT
  # (|| true): a truncated/changed format leaves the vars empty and stage_attack_dwell safely
  # falls back to the manifest window — never breaks the attack, never widens DWELL wrongly.
  kc_out="$(aws ssm get-command-invocation --command-id "${cid}" --instance-id "${siem}" --query StandardOutputContent --output text)"
  printf '%s\n' "${kc_out}"
  atk_start="$(printf '%s' "${kc_out}" | grep -oE 'run starting \([0-9]{2}:[0-9]{2}:[0-9]{2}Z\)' | grep -oE '[0-9]{2}:[0-9]{2}:[0-9]{2}Z' | head -1 || true)"
  atk_end="$(printf '%s' "${kc_out}" | grep -oE 'run complete \([0-9]{2}:[0-9]{2}:[0-9]{2}Z\)' | grep -oE '[0-9]{2}:[0-9]{2}:[0-9]{2}Z' | tail -1 || true)"
  log "${siem} -> ${status}. kill-chain ${mode} done."
  # Fold the cleanup INTO the attack: after a real run, scrub the rig telemetry + remove the
  # kill-chain tooling so the dataset isn't obviously synthetic to a fresh session. Skipped
  # for the revert mode and when KEEP_RIG=1 (keep raw rig telemetry, e.g. the E2E sentinel).
  # Non-fatal — a scrub hiccup never fails the attack.
  if [ "${mode}" = "run" ] && [ "${KEEP_RIG:-0}" != "1" ]; then
    log "auto-cleanup (set KEEP_RIG=1 to skip): scrubbing Linux rig telemetry + tooling"
    cmd_attack_cleanup apply linux || log "WARN: auto-cleanup reported issues (non-fatal)"
  fi
  # Record the run window (end = now, after cleanup, so Beats shipping lag is covered).
  # For a profiled run, the manifest's techniques + window come from the profile file, and it
  # carries the profile slug so `make coverage` scores exactly this adversary.
  [ "${mode}" = "run" ] && write_run_manifest linux "${run_start}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${profile_file}" "${prof_slug}"
  # DWELL=1 (opt-in, profile-only): spread the just-fired burst across the profile's tempo
  # timeline — reindex the foothold/dwell/escalation slices backdated into *-baseline-*, delete
  # the live originals, leave the burst live at T0 (§5). Non-fatal.
  if [ "${mode}" = "run" ] && [ "${DWELL:-0}" = "1" ] && [ -n "${prof_slug}" ]; then
    stage_dwell linux "${manifest}" "${siem}" "${atk_start}" "${atk_end}"
  fi
}

# Apply DWELL=1 campaign-dwell staging for a host, opening a temporary ES tunnel if one is not
# already up (mirrors the scrub's tunnel handling). Non-fatal.
stage_dwell() {
  local host="$1" manifest="$2" siem="$3" atk_start="${4:-}" atk_end="${5:-}" dwell_pid=""
  log "DWELL=1: staging campaign dwell for $(basename "${manifest}") (${host}) — foothold weeks back → burst now"
  if ! curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null; then
    aws ssm start-session --target "${siem}" --document-name AWS-StartPortForwardingSession \
      --parameters "{\"portNumber\":[\"9200\"],\"localPortNumber\":[\"${RANGE_LPORT}\"]}" >/dev/null 2>&1 &
    dwell_pid=$!
    for _ in $(seq 1 30); do curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null && break; sleep 1; done
  fi
  ES_PASS="$(espw)" uv run --project "${HERE}/.." python "${HERE}/stage_attack_dwell.py" --apply \
    --manifest "${manifest}" --host "${host}" --es-url "https://localhost:${RANGE_LPORT}" \
    --attack-start-time "${atk_start}" --attack-end-time "${atk_end}" \
    || log "WARN: DWELL staging failed (non-fatal)"
  [ -n "${dwell_pid}" ] && kill "${dwell_pid}" 2>/dev/null || true
}

# Combined attack command: ingest EVTX samples into ES, then run ART + PurpleSharp on the
# Windows range box via SSM.  This is the single canonical entry point for attack simulation.
#
# EVTX samples: EVTX_DIR, fetched there at the pinned commit when missing (resolve_evtx_dir).
# The Defender gate's PowerShell (pure, tested): fetch the current defender-off.ps1 from the
# provisioning bundle, then run it. It re-applies the policy keys and throws while any real-time
# protection is still on; the catch prints why and fails the command (exit 1; Write-Error would
# throw under 'Stop' before reaching it).
build_defender_gate_cmd() {
  local bucket="$1" region="$2" script='C:\range\windows\defender-off.ps1'
  printf '%s' "\$ErrorActionPreference='Stop'; try { Read-S3Object -BucketName ${bucket} -Key provisioning/windows/defender-off.ps1 -File '${script}' -Region ${region} | Out-Null; & '${script}' } catch { Write-Output \"ERROR: \$(\$_.Exception.Message)\"; exit 1 }"
}

# Microsoft Defender must be off before an attack run: it quarantines the tools, so the run would be
# partial and the telemetry incomplete. A failed, timed-out or unreadable check refuses the run.
windows_defender_gate() {
  local win="$1" bucket="$2"
  log "checking Microsoft Defender is off on ${win} (re-applies the policy keys first)"
  if ! ssm_run_print "${win}" AWS-RunPowerShellScript "$(ssm_params "$(build_defender_gate_cmd "${bucket}" "${REGION}")")" >&2; then
    log "ERROR: the Microsoft Defender check failed on ${win} (still on, or the check could not run: see above) — refusing to run (nothing ingested)"
    return 1
  fi
}

cmd_attack_windows() {
  local win cmd params evtx_dir bucket run_start
  local apt="${APT:-}" manifest="" prof_slug="" win_run_techs="" psharp_csv=""

  # --- 0. Resolve Windows range box instance ID ---
  win="$(tf output -raw windows_instance_id 2>/dev/null || echo null)"
  if [ "${win}" = "null" ] || [ -z "${win}" ]; then
    log "Windows range box not in terraform state — run 'make up' first"
    return 1
  fi

  # --- 0b. Fail CLOSED on a bad/leg-less profile BEFORE ingesting EVTX (which mutates ES) ---
  # An unknown APT, or a valid profile with no Windows leg, must be rejected here — not after the
  # 37k-event EVTX corpus has already been cloned + ingested for a run that then does nothing.
  if [ -n "${apt}" ]; then
    manifest="$(resolve_apt_manifest "${apt}")" || return 1
    if [ -z "$(profile_host_techniques "${manifest}" windows art,purplesharp)" ]; then
      log "ERROR: profile '${apt}' has no executable Windows steps — refusing to run (nothing ingested)"
      return 1
    fi
  fi

  # --- 0c. Defender off, checked BEFORE ingesting EVTX: a run it would break never mutates ES ---
  bucket="$(tf output -raw artifact_bucket)"
  # this checkout's script, not the copy from the last apply (a range up before the gate has none)
  aws s3 cp "${HERE}/../provisioning/windows/defender-off.ps1" \
    "s3://${bucket}/provisioning/windows/defender-off.ps1" >/dev/null
  wait_ssm_online "${win}"
  windows_defender_gate "${win}" "${bucket}" || return 1

  # --- 1. Resolve EVTX directory (fetched at the pinned commit when missing) ---
  evtx_dir="$(resolve_evtx_dir)" || {
    log "attack-windows: could not resolve EVTX dir; skipping EVTX ingest"
    evtx_dir=""
  }
  # --- 2. Ingest EVTX samples into range ES ---
  if [ -n "${evtx_dir}" ]; then
    if run_evtx_ingest "${evtx_dir}"; then
      log "attack-windows: EVTX ingest complete"
    else
      log "attack-windows: EVTX ingest had errors (continuing to ART step)"
    fi
  fi

  # --- 3. Run ART + PurpleSharp on the Windows range box ---
  # APT=<slug> fires ONE adversary's Windows leg instead of the full chain (empty = full chain).
  if [ -n "${apt}" ]; then
    manifest="$(resolve_apt_manifest "${apt}")" || return 1
    prof_slug="${apt}"
    ensure_windows_profile_file "${manifest}" "${prof_slug}" >/dev/null || return 1
    aws s3 cp "${HERE}/../provisioning/windows/attack/windows-killchain.${prof_slug}.generated.ps1" \
      "s3://${bucket}/provisioning/windows/attack/windows-killchain.${prof_slug}.generated.ps1" >/dev/null
    win_run_techs="$(profile_host_techniques "${manifest}" windows art,purplesharp)"
    if [ -z "${win_run_techs}" ]; then
      log "ERROR: profile ${prof_slug} has no executable Windows steps (Windows leg not available)"
      return 1
    fi
    # Raw comma-separated PurpleSharp technique list ('' when the profile declares none);
    # build_windows_attack_cmd single-quotes it for -Techniques.
    psharp_csv="$(profile_host_techniques "${manifest}" windows purplesharp)"
    log "profile: ${prof_slug} ($(basename "${manifest}")) — Windows leg"
  fi
  wait_ssm_online "${win}"
  run_start="$(date -u +%Y-%m-%dT%H:%M:%SZ)"   # window start for the coverage scope
  log "running ATT&CK scenarios on Windows range box ${win}${apt:+ [profile=${prof_slug}]}; telemetry -> winlogbeat-*"
  # Self-heal attack-tools.ps1 if the post-run cleanup removed it; for a profile ALSO fetch the
  # specific profile .ps1 and run it via -KillChainFile (build_windows_attack_cmd is pure/tested).
  cmd="$(build_windows_attack_cmd "${bucket}" "${REGION}" "${prof_slug}" "${psharp_csv}")"
  params="$(CMD="${cmd}" python3 -c 'import json,os;print(json.dumps({"commands":[os.environ["CMD"]]}))')"
  # Fold cleanup INTO the attack: after the scenario, scrub the Windows rig telemetry +
  # remove ART/PurpleSharp/attack-tools.ps1 so the dataset isn't obviously synthetic. Set
  # KEEP_RIG=1 to keep raw rig telemetry (e.g. the E2E sentinel poll). Non-fatal.
  if run_and_wait "${win}" AWS-RunPowerShellScript "${params}"; then
    if [ "${KEEP_RIG:-0}" != "1" ]; then
      log "auto-cleanup (set KEEP_RIG=1 to skip): scrubbing Windows rig telemetry + tooling"
      cmd_attack_cleanup apply windows || log "WARN: auto-cleanup reported issues (non-fatal)"
    fi
    # For a profile run, techniques come from the manifest YAML (the .ps1 is scrub-clean) and the
    # manifest carries the profile slug so `make coverage` scores exactly this adversary.
    write_run_manifest windows "${run_start}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "" "${prof_slug}" "${win_run_techs}"
  else
    return 1
  fi
}

# ── CS IR demo: obfuscated-command plants (scenarios/ir-demo, docs/demo-ir-live-range.md) ──
# Runs the generated plant scripts on the Linux box and the Windows box: each command hides a C2 URL
# behind encoding or encryption (nothing is contacted). Writes the ground truth and the time window
# to .runs/plant-obfuscated.json for `make ir-demo-check`. Re-runnable: each run plants afresh.
cmd_plant_obfuscated() {
  local demo="${HERE}/../scenarios/ir-demo" siem win bucket start lin_cmd win_cmd
  siem="$(tf output -raw siem_linux_instance_id)"
  win="$(tf output -raw windows_instance_id 2>/dev/null || echo null)"
  if [ "${win}" = "null" ] || [ -z "${win}" ]; then log "Windows range box not in terraform state — run 'make up' first"; return 1; fi
  bucket="$(tf output -raw artifact_bucket)"
  (cd "${HERE}/.." && uv run --quiet python scenarios/ir-demo/generate_plants.py --check) \
    || { log "the generated plants are out of date: run 'make gen-ir-demo' and commit"; return 1; }
  aws s3 cp "${demo}/plant-linux.generated.sh" "s3://${bucket}/scenarios/ir-demo/plant-linux.generated.sh" >/dev/null
  aws s3 cp "${demo}/plant-windows.generated.ps1" "s3://${bucket}/scenarios/ir-demo/plant-windows.generated.ps1" >/dev/null
  aws s3 cp "${HERE}/../provisioning/windows/defender-off.ps1" "s3://${bucket}/provisioning/windows/defender-off.ps1" >/dev/null
  start="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  wait_ssm_online "${siem}"
  log "planting the Linux obfuscated commands on ${siem}"
  lin_cmd="export AWS_DEFAULT_REGION=${REGION}; f=/tmp/ir-demo-plant.sh; aws s3 cp s3://${bucket}/scenarios/ir-demo/plant-linux.generated.sh \$f >/dev/null && sh \$f; rc=\$?; rm -f \$f; exit \$rc"
  ssm_run_print "${siem}" AWS-RunShellScript "$(ssm_params "${lin_cmd}")" || { log "ERROR: the Linux plants failed (see above)"; return 1; }

  wait_ssm_online "${win}"
  windows_defender_gate "${win}" "${bucket}" || return 1
  log "planting the Windows obfuscated commands on ${win}"
  win_cmd="\$ErrorActionPreference='Stop'; \$f='C:\\range\\ir-demo-plant.ps1'; Read-S3Object -BucketName ${bucket} -Key scenarios/ir-demo/plant-windows.generated.ps1 -File \$f -Region ${REGION} | Out-Null; try { & \$f } finally { Remove-Item \$f -ErrorAction SilentlyContinue }"
  ssm_run_print "${win}" AWS-RunPowerShellScript "$(ssm_params "${win_cmd}")" || { log "ERROR: the Windows plants failed (see above)"; return 1; }

  mkdir -p "${HERE}/../.runs"
  START="${start}" END="$(date -u +%Y-%m-%dT%H:%M:%SZ)" LINUX="${siem}" WINDOWS="${win}" python3 -c '
import json, os, sys
truth = json.load(open(sys.argv[1]))
truth.update(start=os.environ["START"], end=os.environ["END"],
             instances={"linux": os.environ["LINUX"], "windows": os.environ["WINDOWS"]})
print(json.dumps(truth, indent=2))' "${demo}/ground-truth.json" > "${HERE}/../.runs/plant-obfuscated.json"
  log "planted $(grep -c '"id"' "${demo}/ground-truth.json") obfuscated commands; ground truth -> .runs/plant-obfuscated.json"
  # the stage's own traces (the S3 fetch, the script file names) would tell an investigator it is
  # staged: wait for the logs to ship, then run the range's harness scrub on ES only (no box tooling)
  sleep 60
  log "scrubbing the plant stage's own traces from ES (markers: ir-demo-plant, scenarios/ir-demo)"
  cmd_attack_cleanup apply es || log "WARN: the scrub reported issues (non-fatal; see above)"
}

# ── CS IR demo data: every plant and log on both boxes (docs/demo-ir-live-range.md) ──
# The range's own stages in the verified order, so the demo is one command after 'make up'. The CEF SSH
# dataset is loaded when SEED_DATA=/path/to/ssh.cef names it (skipped otherwise, as in 'make up').
cmd_ir_demo_data() {
  log "IR demo data 1/5: the Linux kill chain"
  cmd_attack run
  log "IR demo data 2/5: the Windows chain (ART + PurpleSharp; the EVTX corpus)"
  cmd_attack_windows
  log "IR demo data 3/5: OTRF Security-Datasets (after the attack: their timeline anchors to it)"
  cmd_ingest_datasets
  log "IR demo data 4/5: the CEF SSH dataset (SEED_DATA=${SEED_DATA:-unset})"
  auto_seed
  log "IR demo data 5/5: the obfuscated commands"
  cmd_plant_obfuscated
  log "IR demo data loaded: ground truth in .runs/ (attack-linux.json, attack-windows.json, plant-obfuscated.json)"
}

# Post-attack cleanup. Removes the ART / PurpleSharp / kill-chain TOOLING from the
# boxes AND scrubs the harness's OWN telemetry from ES — the rig fingerprints
# (Invoke-AtomicTest, install-atomicredteam, PurpleSharp, attack-tools.ps1, the
# run-killchain.sh wrapper, the cs-range sentinel) that would let a fresh
# investigation session dismiss the dataset as fake. Genuine technique telemetry
# (systeminfo, schtasks, cat /etc/shadow, …) is PRESERVED — see
# scripts/scrub_attack_telemetry.py for the exact marker set + preservation probe.
#   range.sh attack-cleanup         -> DRY RUN (list on-box tooling + count rig telemetry)
#   range.sh attack-cleanup apply   -> remove tooling + _delete_by_query the rig telemetry
#   range.sh attack-cleanup [apply] [scope]   scope ∈ all (default) | linux | windows
# (the attack commands call this scoped to the box they hit; the ES scrub is rig-only
# and always runs over all live-beat indices.)
cmd_attack_cleanup() {
  local mode="${1:-dry-run}" scope="${2:-all}" siem win win_ps lin_sh
  siem="$(tf output -raw siem_linux_instance_id)"
  win="$(tf output -raw windows_instance_id 2>/dev/null || echo null)"
  log "attack-cleanup (${mode}, scope=${scope}) — tooling removal + harness-telemetry scrub"

  # --- Phase A: on-box attack tooling (Test-Path/ls AFTER removal = verification) ---
  # shellcheck disable=SC2016  # $(Test-Path ...) / $_ are PowerShell, evaluated ON THE
  # HOST by SSM — they must stay literal here, NOT expand in this bash script.
  if [ "${mode}" = "apply" ]; then
    win_ps='Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "C:\AtomicRedTeam","C:\AttackTools","C:\range\windows\attack-tools.ps1","C:\range\windows\attack","C:\ProgramData\Microsoft\Windows\Caches\SysCacheSvc.exe"; try { Remove-MpPreference -ExclusionPath "C:\ProgramData\Microsoft\Windows\Caches" -ErrorAction SilentlyContinue } catch {}; Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match "Atomic|T1053|spawn" } | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue; try { Uninstall-Module powershell-yaml -AllVersions -Force -ErrorAction SilentlyContinue } catch {}; "AtomicRedTeam exists: $(Test-Path C:\AtomicRedTeam)"; "AttackTools exists: $(Test-Path C:\AttackTools)"; "attack-tools.ps1 exists: $(Test-Path C:\range\windows\attack-tools.ps1)"; "generated kill-chain exists: $(Test-Path C:\range\windows\attack)"; "PurpleSharp (SysCacheSvc.exe) exists: $(Test-Path C:\ProgramData\Microsoft\Windows\Caches\SysCacheSvc.exe)"'
    lin_sh='rm -rf /opt/range/linux/attack /tmp/range-kc /tmp/impact-target.bin; echo "remaining tooling:"; ls -d /opt/range/linux/attack /tmp/range-kc /tmp/impact-target.bin 2>/dev/null || echo "(none)"'
  else
    win_ps='"DRY RUN — present on box:"; "AtomicRedTeam: $(Test-Path C:\AtomicRedTeam)"; "AttackTools: $(Test-Path C:\AttackTools)"; "attack-tools.ps1: $(Test-Path C:\range\windows\attack-tools.ps1)"; "generated kill-chain: $(Test-Path C:\range\windows\attack)"; "PurpleSharp (SysCacheSvc.exe): $(Test-Path C:\ProgramData\Microsoft\Windows\Caches\SysCacheSvc.exe)"; "atomic scheduled tasks:"; Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match "Atomic|T1053|spawn" } | Select-Object -ExpandProperty TaskName'
    lin_sh='echo "DRY RUN — present on box:"; ls -d /opt/range/linux/attack /tmp/range-kc /tmp/impact-target.bin 2>/dev/null || echo "(none)"'
  fi
  # Phase A failures must NOT be swallowed: under the auto-cleanup callers
  # (cmd_attack_cleanup ... || log) errexit is disabled inside this function, so a failed
  # ssm_run_print would otherwise continue and the function could still return the scrub's
  # status (possibly 0) while tooling stays on the host. Capture both into phase_a_rc.
  local phase_a_rc=0
  if [ "${scope}" = "all" ] || [ "${scope}" = "windows" ]; then
    log "Phase A (Windows tooling) on ${win}"
    if [ "${win}" != "null" ] && [ -n "${win}" ]; then
      ssm_run_print "${win}" AWS-RunPowerShellScript "$(ssm_params "${win_ps}")" \
        || { phase_a_rc=$?; log "WARN: Windows tooling cleanup FAILED (rc=${phase_a_rc}) — tooling may remain on ${win}"; }
    else
      log "Windows host not in state; skipping Windows tooling cleanup"
    fi
  fi
  if [ "${scope}" = "all" ] || [ "${scope}" = "linux" ]; then
    log "Phase A (Linux tooling) on ${siem}"
    ssm_run_print "${siem}" AWS-RunShellScript "$(ssm_params "${lin_sh}")" \
      || { phase_a_rc=$?; log "WARN: Linux tooling cleanup FAILED (rc=${phase_a_rc}) — tooling may remain on ${siem}"; }
  fi

  # --- Phase B: ES harness-telemetry scrub (over the tunnel; opens one if needed) ---
  local opened=0 ssm_pid="" pw scrub_apply=""
  [ "${mode}" = "apply" ] && scrub_apply="--apply"
  if ! curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null; then
    if ss -tlnpH 2>/dev/null | awk -v p="127.0.0.1:${RANGE_LPORT}" '$4==p' | grep -q .; then
      log "scrub: port ${RANGE_LPORT} occupied but ES not responding; aborting (set RANGE_LPORT)"; return 1
    fi
    log "scrub: opening a temporary ES tunnel"
    aws ssm start-session --target "${siem}" --document-name AWS-StartPortForwardingSession \
      --parameters "{\"portNumber\":[\"9200\"],\"localPortNumber\":[\"${RANGE_LPORT}\"]}" >/dev/null 2>&1 &
    ssm_pid=$!; opened=1
    for _ in $(seq 1 30); do curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null && break; sleep 1; done
  fi
  pw="$(espw)"
  log "Phase B: scrubbing harness telemetry from ES (${scrub_apply:-dry-run})"
  # '|| rc=$?' so a non-zero scrub (e.g. 3 = residual tells remain, 1 = ES unreachable) does
  # NOT trip 'set -e' on the direct 'attack-cleanup apply' path and skip the tunnel teardown.
  local rc=0
  uv run --project "${HERE}/.." python "${HERE}/scrub_attack_telemetry.py" \
    --es-host "https://localhost:${RANGE_LPORT}" --es-user elastic --es-password "${pw}" \
    --es-ca-verify false ${scrub_apply} || rc=$?
  # Always tear down a tunnel WE opened, even if the scrub exited non-zero.
  [ "${opened}" = 1 ] && [ -n "${ssm_pid}" ] && kill "${ssm_pid}" 2>/dev/null || true
  # Surface on-box tooling-removal failures even when the ES scrub succeeded.
  if [ "${phase_a_rc}" -ne 0 ] && [ "${rc}" -eq 0 ]; then rc="${phase_a_rc}"; fi
  return "${rc}"
}

# Start the CrowdSentinel MCP server pointed at the range ES (via the localhost:RANGE_LPORT
# tunnel that 'make connect' opens). Streams the server's live logs. Then run /mcp in Claude Code.
cmd_mcp() {
  local csdir sw pw
  csdir="$(find_cs_repo "${HERE}/..")" || csdir=""
  sw="${csdir}/switch-transport.sh"
  [ -n "${csdir}" ] && [ -f "${sw}" ] || { echo "CrowdSentinel MCP server not found: clone it next to this repository or set CS_REPO=/path/to/CrowdSentinels-AI-MCP" >&2; exit 1; }
  if ! curl -sk -o /dev/null --max-time 3 "https://localhost:${RANGE_LPORT}" 2>/dev/null; then
    echo "tunnel not up on localhost:${RANGE_LPORT} — run 'make connect' in another shell first" >&2; exit 1
  fi
  # switch-transport.sh LOADS ${csdir}/.env and that file's ELASTICSEARCH_PASSWORD takes
  # precedence over any env var we export — so a stale .env from a PRIOR range deploy makes
  # the server fail ES auth ("unable to authenticate user [elastic]"). Rewrite .env with
  # THIS range's current ES password (from SSM; mode 600) so make mcp never trips on a stale
  # credential. (range-mcp.sh does the same; this keeps the make path correct too.)
  pw="$(espw)"
  # Only the Elasticsearch/MCP lines are ours; every other line (threat-intel API keys, ...) is kept.
  local keys='^(ELASTICSEARCH_HOSTS|ELASTICSEARCH_USERNAME|ELASTICSEARCH_PASSWORD|ELASTICSEARCH_API_KEY|ELASTICSEARCH_CLOUD_ID|VERIFY_CERTS|DISABLE_HIGH_RISK_OPERATIONS|MCP_SERVER_HOST|MCP_SERVER_PORT)='
  ( umask 077
    { grep -vE "${keys}|^# Auto-generated by range.sh" "${csdir}/.env" 2>/dev/null || true
      cat <<EOF
# Auto-generated by range.sh — points the CrowdSentinel MCP server at the range ES.
ELASTICSEARCH_HOSTS=https://localhost:${RANGE_LPORT}
ELASTICSEARCH_USERNAME=elastic
ELASTICSEARCH_PASSWORD=${pw}
VERIFY_CERTS=false
DISABLE_HIGH_RISK_OPERATIONS=true
MCP_SERVER_HOST=127.0.0.1
MCP_SERVER_PORT=8000
EOF
    } > "${csdir}/.env.range.tmp" && mv "${csdir}/.env.range.tmp" "${csdir}/.env" )
  log "refreshed the Elasticsearch lines of ${csdir}/.env with this range's ES password (other lines kept)"
  log "starting CrowdSentinel MCP server -> range ES (localhost:${RANGE_LPORT}). In Claude Code: /mcp to reconnect."
  bash "${sw}" http
}

# Fetch the MCP api_client.yaml from the SIEM host -> local gitignored file, ready for
# VELOCIRAPTOR_API_CONFIG. Pairs with vr-connect (the 8001 tunnel). Uses SSM RunCommand
# (not an SSM param): the api_client.yaml is ~4.3KB, over the SSM Standard-tier 4096-char
# limit, and is operator-only — so it's catted from the host on demand (base64 over SSM).
cmd_vr_config() {
  local out siem cid status b64
  out="${HERE}/../.vr/api_client.yaml"
  mkdir -p "$(dirname "${out}")"
  siem="$(tf output -raw siem_linux_instance_id)"
  cid="$(aws ssm send-command --instance-ids "${siem}" --document-name AWS-RunShellScript \
    --parameters '{"commands":["base64 -w0 /etc/velociraptor/api_client.yaml"]}' \
    --query Command.CommandId --output text)"
  for _ in $(seq 1 30); do
    status="$(aws ssm get-command-invocation --command-id "${cid}" --instance-id "${siem}" \
      --query Status --output text 2>/dev/null || echo Pending)"
    case "${status}" in Success|Failed) break ;; esac; sleep 2
  done
  [ "${status}" = Success ] || { echo "could not read api_client.yaml from ${siem} (status: ${status})" >&2; exit 1; }
  b64="$(aws ssm get-command-invocation --command-id "${cid}" --instance-id "${siem}" \
    --query StandardOutputContent --output text)"
  echo "${b64}" | base64 -d > "${out}"
  [ -s "${out}" ] || { echo "api_client.yaml empty (is Velociraptor provisioned?)" >&2; exit 1; }
  chmod 0600 "${out}"
  log "wrote ${out}"
  log "in another shell:  ./scripts/range.sh vr-connect   (then)  export VELOCIRAPTOR_API_CONFIG=${out}"
}

# SSM port-forward localhost:8001 -> SIEM host's Velociraptor API (mirrors cmd_connect).
# The api_client.yaml's connection string is 127.0.0.1:8001, so this Just Works.
cmd_vr_connect() {
  local siem; siem="$(tf output -raw siem_linux_instance_id)"
  log "tunnel localhost:8001 -> ${siem} Velociraptor API (Ctrl-C to close)"
  log "in another shell:  export VELOCIRAPTOR_API_CONFIG=${HERE}/../.vr/api_client.yaml  (run vr-config first)"
  aws ssm start-session --target "${siem}" --document-name AWS-StartPortForwardingSession \
    --parameters '{"portNumber":["8001"],"localPortNumber":["8001"]}'
}

# Only dispatch when executed directly; sourcing (e.g. unit tests) just loads the functions.
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
case "${1:-}" in
  up)                shift; cmd_up "$@" ;;
  provision)         cmd_provision ;;
  provision-windows) cmd_provision_windows ;;
  connect)           cmd_connect ;;
  seed)              shift; cmd_seed "${1:-}" ;;
  ingest-evtx)       shift; cmd_ingest_evtx "${1:-}" ;;
  ingest-datasets)   cmd_ingest_datasets ;;
  attack)            shift; cmd_attack "${1:-run}" ;;
  attack-windows)    cmd_attack_windows ;;
  attack-cleanup)    shift; cmd_attack_cleanup "${1:-dry-run}" "${2:-all}" ;;
  plant-obfuscated)  cmd_plant_obfuscated ;;
  ir-demo-data)      cmd_ir_demo_data ;;
  mcp)               cmd_mcp ;;
  espw)              espw ;;
  vr-config)         cmd_vr_config ;;
  vr-connect)        cmd_vr_connect ;;
  destroy)           cmd_destroy ;;
  posture-up)        cmd_posture_up ;;
  posture-provision) network_domain_init; cmd_posture_provision; cmd_posture_pin ;;
  posture-pin)       network_domain_init; cmd_posture_pin ;;
  posture-connect)   network_domain_init; cmd_posture_connect ;;
  posture-disconnect) cmd_posture_disconnect ;;
  posture-plant)     cmd_posture_plant ;;
  posture-status)    cmd_posture_status ;;
  posture-down)      cmd_posture_down ;;
  *) echo "usage: range.sh {up|provision|provision-windows|connect|mcp|seed [FILE]|ingest-evtx [DIR]|ingest-datasets|attack [cleanup]|attack-windows|attack-cleanup [apply] [scope: all|linux|windows]|espw|vr-config|vr-connect|destroy|posture-up|posture-provision|posture-pin|posture-connect|posture-disconnect|posture-plant|posture-status|posture-down}   (attack honours APT=<slug>)" >&2; exit 1 ;;
esac
fi
