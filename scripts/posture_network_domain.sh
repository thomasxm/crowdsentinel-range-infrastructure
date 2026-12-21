# shellcheck shell=bash
# Posture network domain operator commands, sourced by scripts/range.sh (which provides log,
# wait_ssm_online, run_and_wait, ssm_run_print, ssm_params, REGION, ACCOUNT, ROLE_ARN, HERE).
# Design: docs/plans/2026-11-14-posture-network-domain-design.md.
#
#   range.sh posture-up         apply terraform/posture-network-domain, provision every target over SSM
#                               Run Command, pin, arm the backstop. FAIL-SAFE like `up`: any
#                               failure destroys the network domain (KEEP_ON_FAIL=1 keeps it).
#   range.sh posture-provision  (re-)run provisioning/posture/{windows,linux}/bootstrap.*
#   range.sh posture-pin        fetch WinRM certificates, sshd host keys and scan password over SSM
#   range.sh posture-connect    SSM port forwards on 127.0.0.1 (background; see NETWORK_DOMAIN_FORWARDS)
#   range.sh posture-disconnect stop those port forwards
#   range.sh posture-plant      the lab fixtures on every target that is up (provisioning/posture/
#                               {linux/plant.sh,windows/plant.ps1}): what posture should find and fix
#   range.sh posture-status     what is deployed, tunnels, backstop, the local Linux box
#   range.sh posture-down       disconnect, destroy, disarm the backstop, verify nothing is left;
#                               remove the local Linux box
#
# POSTURE_LINUX        local (default), aws or keep: where the ubuntu2404 target runs. local is a
#                      container on this machine (scripts/posture_local_linux.sh) on the same
#                      127.0.0.1:2324: free, and it reaches Ubuntu's mirrors, so posture can patch it.
#                      aws: on the network domain. keep: a running local box is left exactly as it is
#                      (not rebuilt, planted or removed; only pinned again), for a Windows-only run.
#
# POSTURE_SCAN_PUBKEY  path to posture's scan key (.pub): the scan account on every SSH target
#                      (Linux, Windows OpenSSH)
# POSTURE_PATCH_PUBKEY optional: posture's patch key (.pub); Linux targets then get the patch
#                      account (NOPASSWD sudo). Without it they are scan-only.
# POSTURE_TARGETS      optional: deploy only these targets (comma-separated, e.g. win2022,ubuntu2404;
#                      unset: all of them). With POSTURE_LINUX=local, ubuntu2404 means the local box.
# POSTURE_BACKSTOP_HOURS (default 8, 0 = off): a systemd --user timer runs posture-down this
#                      long after posture-up, so a forgotten network domain does not bill overnight.

NETWORK_DOMAIN_TFDIR="${HERE}/../terraform/posture-network-domain"
# every target terraform/posture-network-domain/variables.tf defines (a unit test keeps them equal)
NETWORK_DOMAIN_TARGETS=(win2025 win2022 dc2022 ubuntu2204 ubuntu2404)
NETWORK_DOMAIN_PLANT_LINUX="${HERE}/../provisioning/posture/linux/plant.sh"
NETWORK_DOMAIN_PLANT_WINDOWS="${HERE}/../provisioning/posture/windows/plant.ps1"
# shared with the range Windows box: a planted target has Defender off first (it removes fixtures)
NETWORK_DOMAIN_DEFENDER_OFF="${HERE}/../provisioning/windows/defender-off.ps1"
NETWORK_DOMAIN_DIR="${POSTURE_NETWORK_DOMAIN_DIR:-$(cd "${HERE}/.." && pwd)/.posture-network-domain}"
NETWORK_DOMAIN_STATE_KEY="posture-network-domain/terraform.tfstate" # the backend key, also read by vpc_ranges.sh
NETWORK_DOMAIN_BOOTSTRAP_WINDOWS="${HERE}/../provisioning/posture/windows/bootstrap.ps1"
NETWORK_DOMAIN_BOOTSTRAP_LINUX="${HERE}/../provisioning/posture/linux/bootstrap.sh"
NETWORK_DOMAIN_BACKSTOP_UNIT="crowdsentinel-posture-network-domain-backstop"
# the unit's name before 2026-11-20 ("enclave"): a timer armed by older code is stopped too
NETWORK_DOMAIN_OLD_BACKSTOP_UNIT="crowdsentinel-posture-enclave-backstop"
NETWORK_DOMAIN_PARAM_PATH="/crowdsentinel-range/posture-network-domain"
NETWORK_DOMAIN_PARAM="${NETWORK_DOMAIN_PARAM_PATH}/scan_password"
# every secret the network domain may store (the cost check proves each is gone)
NETWORK_DOMAIN_SECRETS=(scan_password dsrm_password audit_password windows_patch_password)
# what each Terraform output a command line carries must look like (checked before it is used)
NETWORK_DOMAIN_ACCOUNT_RE='^[a-z][a-z0-9-]{2,19}$'
NETWORK_DOMAIN_AD_DOMAIN_RE='^[a-z][a-z0-9-]{0,13}[a-z0-9]\.internal$'
NETWORK_DOMAIN_PARAMETER_RE='^/crowdsentinel-range/[a-z0-9/_-]+$'
# target:remote-port:local-port (PSRP 5986, OpenSSH 22), all on 127.0.0.1 here
NETWORK_DOMAIN_FORWARDS=("win2025:5986:15986" "win2025:22:2322" "win2022:5986:25986" "dc2022:5986:35986"
  "ubuntu2404:22:2324" "ubuntu2204:22:2325")

# Run directly, posture_local_linux.sh has defined its functions and sources this file: not again
# shellcheck source=SCRIPTDIR/posture_local_linux.sh
declare -F local_linux_mode >/dev/null || . "${HERE}/posture_local_linux.sh"

network_domain_tf() { terraform -chdir="${NETWORK_DOMAIN_TFDIR}" "$@"; }

network_domain_init() {
  require_own_state_bucket || return 1
  network_domain_tf init -input=false -reconfigure \
    -backend-config="bucket=${STATE_BUCKET}" \
    -backend-config="key=${NETWORK_DOMAIN_STATE_KEY}" \
    -backend-config="region=${REGION}" \
    -backend-config="encrypt=true" \
    -backend-config="use_lockfile=true" >/dev/null
}

network_domain_vars() {
  export TF_VAR_operator_role_arn="${ROLE_ARN}" TF_VAR_range_account_id="${ACCOUNT}" TF_VAR_region="${REGION}"
}

# Deploys: POSTURE_TARGETS selects targets (unset: all of them).
network_domain_deploy_vars() {
  network_domain_vars
  local selected
  selected="$(network_domain_selected)" || return 1
  if [ -n "${selected}" ]; then export TF_VAR_enabled_targets="${selected}"; else unset TF_VAR_enabled_targets; fi
}

# POSTURE_TARGETS (comma- or space-separated), one checked name per line; nothing when it is unset or
# holds only separators (every target). The one reader of it, so selections always agree.
network_domain_target_names() {
  local name list
  IFS=', ' read -r -a list <<<"${POSTURE_TARGETS:-}"  # no word splitting or globbing of the value
  for name in "${list[@]}"; do
    [ -n "${name}" ] || continue
    [[ "${name}" =~ ^[a-z][a-z0-9-]{1,30}$ ]] || { echo "POSTURE_TARGETS: bad target name '${name:0:40}'" >&2; return 1; }
    printf '%s\n' "${name}"
  done
}

# The targets to deploy on AWS as a JSON list, or nothing for every target. With POSTURE_LINUX=local
# the Linux box is not one of them: the list is then always explicit, and [] when the local box was
# the only target selected. Terraform refuses names its targets map does not define.
network_domain_selected() {
  local names=() quoted=() name mode out
  mode="$(local_linux_mode)" || return 1
  out="$(network_domain_target_names)" || return 1
  [ -z "${out}" ] || mapfile -t names <<<"${out}"
  if [ "${mode}" = aws ] && [ "${#names[@]}" -eq 0 ]; then return 0; fi
  [ "${#names[@]}" -gt 0 ] || names=("${NETWORK_DOMAIN_TARGETS[@]}")
  for name in "${names[@]}"; do
    case "${mode}" in local | keep) [ "${name}" = "${LOCAL_LINUX_TARGET}" ] && continue ;; esac
    quoted+=("\"${name}\"")
  done
  local IFS=,
  printf '[%s]' "${quoted[*]}"
}

# Whether this posture-up brings up the local Linux box: POSTURE_LINUX=local and ubuntu2404 selected
# (no target named selects every target).
network_domain_local_selected() {
  local out
  [ "$(local_linux_mode 2>/dev/null)" = local ] || return 1
  out="$(network_domain_target_names 2>/dev/null)" || return 1
  [ -z "${out}" ] || grep -qx "${LOCAL_LINUX_TARGET}" <<<"${out}"
}

network_domain_deployed() { [ "$(network_domain_tf state list 2>/dev/null | wc -l)" -gt 0 ]; }

network_domain_targets() { network_domain_tf output -json targets | jq -r 'to_entries[] | "\(.key) \(.value.instance_id) \(.value.os) \(.value.openssh) \(.value.role // "member") \(.value.adcs // false)"'; }

# The one line of a posture public key (default POSTURE_SCAN_PUBKEY). Exactly one line, matched
# whole: it is spliced into a command line run as SYSTEM or root, so a second line would be code.
network_domain_pubkey() {
  local var="${1:-POSTURE_SCAN_PUBKEY}" key lines line
  key="${!var:-}"
  [ -n "${key}" ] && [ -f "${key}" ] || { echo "set ${var} to posture's key (.pub)" >&2; return 1; }
  mapfile -t lines <"${key}"
  line="${lines[0]:-}"
  if [ "${#lines[@]}" -ne 1 ] || [ "$(wc -c <"${key}")" -gt $((${#line} + 1)) ] \
    || ! [[ "${line}" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]{68}(\ [A-Za-z0-9@._-]{1,64})?$ ]]; then
    echo "${key}: not a single ssh-ed25519 public key line" >&2
    return 1
  fi
  printf '%s' "${line}"
}

# POSTURE_BACKSTOP_HOURS (0-24, default 8; 0 = no backstop timer) and the guest's own stop
# (POSTURE_GUEST_STOP_HOURS, 1-24, default the backstop hours, or 8 when that is 0): checked
# whole numbers, never passed on unchecked.
network_domain_hours() {
  local name="$1" value="$2" low="$3"
  [[ "${value}" =~ ^[0-9]{1,2}$ ]] && [ "${value}" -ge "${low}" ] && [ "${value}" -le 24 ] \
    || { echo "${name} must be a whole number of hours, ${low}-24 (got '${value}')" >&2; return 1; }
  printf '%s' "${value}"
}

network_domain_backstop_hours() { network_domain_hours POSTURE_BACKSTOP_HOURS "${POSTURE_BACKSTOP_HOURS:-8}" 0; }

network_domain_guest_hours() {
  local backstop
  backstop="$(network_domain_backstop_hours)" || return 1
  [ "${backstop}" = 0 ] && backstop=8
  network_domain_hours POSTURE_GUEST_STOP_HOURS "${POSTURE_GUEST_STOP_HOURS:-${backstop}}" 1
}

# A Terraform output, only if it matches the pattern: values go into a command run as SYSTEM.
network_domain_output() {
  local value
  value="$(network_domain_tf output -raw "$1")" || { echo "could not read the output $1" >&2; return 1; }
  [[ "${value}" =~ $2 ]] || { echo "unexpected $1 '${value:0:40}'" >&2; return 1; }
  printf '%s' "${value}"
}

network_domain_scan_user() { network_domain_output "${1:-scan_user}" "${NETWORK_DOMAIN_ACCOUNT_RE}"; }

# Run bootstrap.ps1 on one Windows target: the script inline, invoked as a script block with its
# parameters (no S3: the network domain has no bucket and no route to one).
network_domain_provision_windows() {
  local name="$1" id="$2" openssh="$3" pubkey="$4" role="${5:-member}" adcs="${6:-false}" hours user cmd ssh_args="" dc_args=""
  local domain dsrm audit_user audit_param patch_user patch_param
  hours="$(network_domain_guest_hours)" || return 1
  user="$(network_domain_scan_user)" || return 1
  [ "${openssh}" = "true" ] && ssh_args=" -EnableOpenSsh -SshPublicKey '${pubkey}'"
  if [ "${role}" = "dc" ]; then
    # each read on its own: a failed one in a combined assignment would not stop it
    domain="$(network_domain_output domain_name "${NETWORK_DOMAIN_AD_DOMAIN_RE}")" || return 1
    dsrm="$(network_domain_output dsrm_password_parameter "${NETWORK_DOMAIN_PARAMETER_RE}")" || return 1
    audit_user="$(network_domain_scan_user audit_user)" || return 1
    audit_param="$(network_domain_output audit_password_parameter "${NETWORK_DOMAIN_PARAMETER_RE}")" || return 1
    patch_user="$(network_domain_scan_user patch_user)" || return 1
    patch_param="$(network_domain_output windows_patch_password_parameter "${NETWORK_DOMAIN_PARAMETER_RE}")" || return 1
    dc_args=" -Role dc -DomainName '${domain}' -DsrmParameter '${dsrm}' -AuditUser '${audit_user}' -AuditParameter '${audit_param}'"
    dc_args+=" -PatchUser '${patch_user}' -PatchParameter '${patch_param}'"
  fi
  case "${adcs}" in
    true) [ "${role}" = "dc" ] || { echo "${name}: the lab certificate authority needs a dc target" >&2; return 1; }
          dc_args+=" -AdcsLab" ;;
    false) ;;
    *) echo "${name}: adcs must be true or false" >&2; return 1 ;;
  esac
  # try/catch: a parameter that fails validation must fail the command, not exit 0. A domain
  # controller's first run promotes it and leaves a reboot marker: exit 3010 makes the SSM agent
  # reboot the instance and run this command again, which then finishes (the script is idempotent).
  cmd="\$ErrorActionPreference = 'Stop'
try {
& {
$(cat "${NETWORK_DOMAIN_BOOTSTRAP_WINDOWS}")
} -ScanUser '${user}' -PasswordParameter '${NETWORK_DOMAIN_PARAM}' -Region '${REGION}' -SafetyHours ${hours}${ssh_args}${dc_args}
} catch { Write-Error \$_; exit 1 }
\$reboot = Join-Path \$env:ProgramData 'posture-target\\reboot'
if (Test-Path \$reboot) { Remove-Item -Path \$reboot -Force; exit 3010 }"
  log "provisioning posture target ${name} (${id}, Windows$([ "${role}" = "dc" ] && echo ', domain controller: one reboot'))"
  run_and_wait "${id}" AWS-RunPowerShellScript "$(ssm_params "${cmd}")" "$([ "${role}" = "dc" ] && echo 360 || echo 180)"
}

# Run bootstrap.sh on one Linux target: the script on bash's stdin through a quoted here-document
# (nothing in it is expanded), its arguments checked here and again by the script.
network_domain_provision_linux() {
  local name="$1" id="$2" pubkey="$3" patchkey="$4" hours user cmd patch_args=""
  hours="$(network_domain_guest_hours)"
  user="$(network_domain_scan_user)"
  if [ -n "${patchkey}" ]; then
    patch_args=" --patch-user '$(network_domain_scan_user patch_user)' --patch-key '${patchkey}'"
  fi
  cmd="bash -s -- --scan-user '${user}' --scan-key '${pubkey}'${patch_args} --safety-hours ${hours} <<'POSTURE_BOOTSTRAP_EOF'
$(cat "${NETWORK_DOMAIN_BOOTSTRAP_LINUX}")
POSTURE_BOOTSTRAP_EOF"
  log "provisioning posture target ${name} (${id}, Linux$([ -n "${patchkey}" ] && echo ', with the patch account'))"
  run_and_wait "${id}" AWS-RunShellScript "$(ssm_params "${cmd}")"
}

# posture's patch key when POSTURE_PATCH_PUBKEY is set, else nothing (scan-only Linux targets)
network_domain_patch_pubkey() {
  [ -n "${POSTURE_PATCH_PUBKEY:-}" ] || return 0
  local key scan
  key="$(network_domain_pubkey POSTURE_PATCH_PUBKEY)" || return 1
  scan="$(network_domain_pubkey)" || return 1
  [ "$(cut -d' ' -f2 <<<"${key}")" != "$(cut -d' ' -f2 <<<"${scan}")" ] \
    || { echo "POSTURE_PATCH_PUBKEY must be a different key from POSTURE_SCAN_PUBKEY" >&2; return 1; }
  printf '%s' "${key}"
}

cmd_posture_provision() {
  local pubkey patchkey name id os openssh role adcs
  pubkey="$(network_domain_pubkey)"
  patchkey="$(network_domain_patch_pubkey)"
  while read -r name id os openssh role adcs; do
    wait_ssm_online "${id}"
    case "${os}" in
      windows) network_domain_provision_windows "${name}" "${id}" "${openssh}" "${pubkey}" "${role}" "${adcs}" ;;
      ubuntu) network_domain_provision_linux "${name}" "${id}" "${pubkey}" "${patchkey}" ;;
      *) echo "${name}: unknown OS family '${os:0:20}'" >&2; return 1 ;;
    esac
  done < <(network_domain_targets)
  if [ "$(local_linux_mode)" = local ] && local_linux_running; then
    log "provisioning the local Linux box"
    local_linux_bootstrap
  fi
}

# The first `ssh-ed25519 <key>` line after ---SSH--- in a pin command's output, else nothing.
network_domain_hostkey() {
  awk '/^---SSH---$/{p=1;next} p && $1=="ssh-ed25519" && $2 ~ /^[A-Za-z0-9+\/=]+$/ {print $1, $2; exit}' <<<"$1"
}

network_domain_pin_windows() {
  local name="$1" id="$2" out pem
  # shellcheck disable=SC2016 # PowerShell variables
  out="$(ssm_run_print "${id}" AWS-RunPowerShellScript "$(ssm_params '$r = Join-Path $env:ProgramData posture-target; if (Test-Path (Join-Path $r error.txt)) { Write-Output ERROR; Get-Content (Join-Path $r error.txt); exit 1 }; if (-not (Test-Path (Join-Path $r ready))) { Write-Output NOT_READY; exit 2 }; Write-Output ---PEM---; Get-Content (Join-Path $r winrm.pem); $k = Join-Path $r ssh_host_ed25519_key.pub; if (Test-Path $k) { Write-Output ---SSH---; Get-Content $k }')" | tr -d '\r')"
  pem="$(awk '/^---PEM---$/{p=1;next} /^---SSH---$/{p=0} p' <<<"${out}")"
  printf '%s\n' "${pem}" >"${NETWORK_DOMAIN_DIR}/${name}-winrm.pem"
  openssl x509 -in "${NETWORK_DOMAIN_DIR}/${name}-winrm.pem" -noout -ext subjectAltName -fingerprint -sha256 >&2
  network_domain_hostkey "${out}" >"${NETWORK_DOMAIN_DIR}/${name}-ssh-hostkey"
  [ -s "${NETWORK_DOMAIN_DIR}/${name}-ssh-hostkey" ] || rm -f "${NETWORK_DOMAIN_DIR}/${name}-ssh-hostkey"
}

# Linux: the ready files and host key, read with sh
network_domain_pin_posix() {
  local name="$1" id="$2" out
  # shellcheck disable=SC2016 # remote shell variables
  out="$(ssm_run_print "${id}" AWS-RunShellScript "$(ssm_params 'd=/var/lib/posture-target; if [ -f "$d/error.txt" ]; then echo ERROR; cat "$d/error.txt"; exit 1; fi; [ -f "$d/ready" ] || { echo NOT_READY; exit 2; }; echo ---SSH---; cat /etc/ssh/ssh_host_ed25519_key.pub')")"
  network_domain_hostkey "${out}" >"${NETWORK_DOMAIN_DIR}/${name}-ssh-hostkey"
  [ -s "${NETWORK_DOMAIN_DIR}/${name}-ssh-hostkey" ] || { echo "${name}: no ed25519 host key in the pin output" >&2; return 1; }
  ssh-keygen -lf "${NETWORK_DOMAIN_DIR}/${name}-ssh-hostkey" >&2
}

# known_hosts for every SSH forward whose target was pinned: [127.0.0.1]:<local port> <key>
network_domain_known_hosts() {
  local spec name remote lport out="${NETWORK_DOMAIN_DIR}/known_hosts"
  : >"${out}.tmp"
  for spec in "${NETWORK_DOMAIN_FORWARDS[@]}"; do
    IFS=: read -r name remote lport <<<"${spec}"
    [ "${remote}" = 22 ] && [ -s "${NETWORK_DOMAIN_DIR}/${name}-ssh-hostkey" ] || continue
    printf '[127.0.0.1]:%s %s\n' "${lport}" "$(cat "${NETWORK_DOMAIN_DIR}/${name}-ssh-hostkey")" >>"${out}.tmp"
  done
  mv -f "${out}.tmp" "${out}"
}

# Pins of hosts that no longer exist must not be trusted for the next ones on the same ports.
network_domain_forget_pins() {
  rm -f "${NETWORK_DOMAIN_DIR}"/*-ssh-hostkey "${NETWORK_DOMAIN_DIR}"/*-winrm.pem "${NETWORK_DOMAIN_DIR}/known_hosts" \
    "${NETWORK_DOMAIN_DIR}/scan-password" "${NETWORK_DOMAIN_DIR}/audit-password" "${NETWORK_DOMAIN_DIR}/windows-patch-password"
}

cmd_posture_pin() {
  local name id os openssh role adcs
  (umask 077 && mkdir -p "${NETWORK_DOMAIN_DIR}")
  network_domain_forget_pins
  while read -r name id os openssh role adcs; do
    case "${os}" in
      windows) (umask 077 && network_domain_pin_windows "${name}" "${id}") ;;
      *) (umask 077 && network_domain_pin_posix "${name}" "${id}") ;;
    esac
  done < <(network_domain_targets)
  (umask 077 && network_domain_known_hosts && network_domain_tf output -raw scan_password >"${NETWORK_DOMAIN_DIR}/scan-password")
  # forget_pins dropped the local Linux box's key with the others: pin it again
  case "$(local_linux_mode)" in
    local) if local_linux_running; then local_linux_pin; fi ;;
    keep)  # not part of this deployment: a failed pin must not tear the new AWS hosts down
      if local_linux_running; then local_linux_pin || log "WARN: could not pin the local Linux box again (make posture-linux-pin)"
      else log "WARN: POSTURE_LINUX=keep: the local Linux box is not running (or Docker did not answer), so it was not pinned. A stopped box: docker start ${LOCAL_LINUX_NAME}, then make posture-linux-pin; posture-linux-up would replace it"; fi ;;
  esac
  network_domain_pin_dc_password audit_password audit-password || return 1
  network_domain_pin_dc_password windows_patch_password windows-patch-password || return 1
  log "pinned to ${NETWORK_DOMAIN_DIR} (certificates, host keys, known_hosts, scan password$(
    [ -f "${NETWORK_DOMAIN_DIR}/audit-password" ] && echo ', audit password')$(
    [ -f "${NETWORK_DOMAIN_DIR}/windows-patch-password" ] && echo ', Windows patch password'); all 0600)"
}

# A domain controller account's password (audit, Windows patch), when a dc target is deployed:
# written whole (a temporary file, then a rename) or not at all; without one, none is left from an
# earlier network domain. $1: the Terraform output, $2: the file under NETWORK_DOMAIN_DIR.
network_domain_pin_dc_password() {
  local output="$1" file="$2" outputs tmp="${NETWORK_DOMAIN_DIR}/.${2}.tmp"
  outputs="$(network_domain_tf output -json)" || { echo "could not read the network domain's outputs" >&2; return 1; }
  if ! printf '%s' "${outputs}" | jq -e --arg o "${output}" '.[$o].value | type == "string" and length > 0' >/dev/null; then
    rm -f "${NETWORK_DOMAIN_DIR}/${file}"
    return 0
  fi
  if ! (umask 077 && printf '%s' "${outputs}" | jq -j --arg o "${output}" '.[$o].value' >"${tmp}" \
        && mv -f "${tmp}" "${NETWORK_DOMAIN_DIR}/${file}"); then
    rm -f "${tmp}"
    return 1
  fi
}

cmd_posture_connect() {
  local spec name remote lport id
  umask 077  # tunnel logs and pid files, like the pins, are the operator's alone
  mkdir -p "${NETWORK_DOMAIN_DIR}"
  for spec in "${NETWORK_DOMAIN_FORWARDS[@]}"; do
    IFS=: read -r name remote lport <<<"${spec}"
    id="$(network_domain_tf output -json targets | jq -r --arg k "${name}" '.[$k].instance_id // empty')"
    [ -n "${id}" ] || continue
    # The plain document forwards to the instance's own localhost (the ...ToRemoteHost one
    # refuses loopback); the plugin listens on 127.0.0.1 here only.
    rm -f "${NETWORK_DOMAIN_DIR}/tunnel-${name}-${remote}.log"  # an existing file would keep its old mode
    nohup aws ssm start-session --target "${id}" --document-name AWS-StartPortForwardingSession \
      --parameters "{\"portNumber\":[\"${remote}\"],\"localPortNumber\":[\"${lport}\"]}" \
      >"${NETWORK_DOMAIN_DIR}/tunnel-${name}-${remote}.log" 2>&1 &
    echo $! >"${NETWORK_DOMAIN_DIR}/tunnel-${name}-${remote}.pid"
    log "${name}:${remote} -> 127.0.0.1:${lport}"
  done
}

cmd_posture_disconnect() {
  local pidfile
  for pidfile in "${NETWORK_DOMAIN_DIR}"/tunnel-*.pid; do
    [ -f "${pidfile}" ] || continue
    kill "$(cat "${pidfile}")" 2>/dev/null || true
    rm -f "${pidfile}" 2>/dev/null || log "WARN: could not remove ${pidfile}"
  done
  log "posture network domain tunnels stopped"
}

# A wall-clock time (OnCalendar, Persistent): it fires after a suspend that spanned it, unlike a
# monotonic --on-active timer. It is a transient unit: a reboot or logout without lingering drops
# it, and `make posture-status` then warns. AWS profile settings travel with it; credentials only
# in environment variables do not (they would sit in the unit's environment).
network_domain_arm_backstop() {
  local hours at env=() var
  hours="$(network_domain_backstop_hours)" || return 1
  network_domain_disarm_backstop  # an earlier timer (either name) never fires on this new deployment
  [ "${hours}" != 0 ] || { log "backstop disabled (POSTURE_BACKSTOP_HOURS=0; any earlier backstop timer was asked to stop): remember 'make posture-down'"; return 0; }
  if ! command -v systemd-run >/dev/null || ! systemctl --user show-environment >/dev/null 2>&1; then
    log "WARN: no systemd user manager: no backstop. Run 'make posture-down' when done."
    return 0
  fi
  # the Linux mode too (a backstop that forgot keep would remove the local box), and the pin folder
  # as an absolute path: a systemd user unit starts in $HOME, not in this checkout
  for var in AWS_PROFILE AWS_DEFAULT_PROFILE AWS_CONFIG_FILE AWS_SHARED_CREDENTIALS_FILE POSTURE_LINUX; do
    [ -n "${!var:-}" ] && env+=("--setenv=${var}=${!var}")
  done
  env+=("--setenv=POSTURE_NETWORK_DOMAIN_DIR=$(realpath -m -- "${NETWORK_DOMAIN_DIR}")")
  [ -n "${AWS_ACCESS_KEY_ID:-}" ] && [ -z "${AWS_PROFILE:-}" ] \
    && log "WARN: credentials from environment variables do not reach the backstop: use a profile"
  at="$(date -u -d "+${hours} hours" '+%Y-%m-%d %H:%M:%S UTC')"
  systemd-run --user --quiet --unit="${NETWORK_DOMAIN_BACKSTOP_UNIT}" --on-calendar="${at}" --timer-property=Persistent=true \
    --setenv=PATH="${PATH}" --setenv=AWS_REGION="${REGION}" --setenv=HOME="${HOME}" "${env[@]}" \
    "${HERE}/range.sh" posture-down
  log "backstop armed: posture-down runs at ${at} unless you run it first (systemctl --user list-timers)"
}

network_domain_disarm_backstop() {
  local unit
  for unit in "${NETWORK_DOMAIN_BACKSTOP_UNIT}" "${NETWORK_DOMAIN_OLD_BACKSTOP_UNIT}"; do
    systemctl --user stop "${unit}.timer" 2>/dev/null || true
    systemctl --user reset-failed "${unit}.service" "${unit}.timer" 2>/dev/null || true
  done
}

# Network-domain-scoped cost check (the range's cost-check.sh covers every Project-tagged resource,
# so it would also flag a range that is legitimately up).
network_domain_cost_check() {
  local left=0 n
  n="$(aws ec2 describe-instances --filters "Name=tag:Role,Values=posture-*" \
        "Name=instance-state-name,Values=pending,running,stopping,stopped" \
        --query 'length(Reservations[].Instances[])' --output text)"
  [ "${n}" = 0 ] || { log "LEFT: ${n} posture instances"; left=1; }
  n="$(aws ec2 describe-vpcs --filters "Name=tag:Name,Values=crowdsentinel-range-posture" --query 'length(Vpcs)' --output text)"
  [ "${n}" = 0 ] || { log "LEFT: the posture network domain VPC (and with it any endpoints)"; left=1; }
  n="$(aws logs describe-log-groups --log-group-name-prefix /crowdsentinel-range/crowdsentinel-range-posture \
        --query 'length(logGroups)' --output text)"
  [ "${n}" = 0 ] || { log "LEFT: the posture network domain flow-log group"; left=1; }
  local err secret
  for secret in "${NETWORK_DOMAIN_SECRETS[@]}"; do
    if err="$(aws ssm get-parameter --name "${NETWORK_DOMAIN_PARAM_PATH}/${secret}" 2>&1 >/dev/null)"; then
      log "LEFT: ${NETWORK_DOMAIN_PARAM_PATH}/${secret}"; left=1
    elif [[ "${err}" != *ParameterNotFound* ]]; then  # throttled/denied is not "gone"
      log "UNKNOWN: could not check ${NETWORK_DOMAIN_PARAM_PATH}/${secret} (${err:0:120})"; left=1
    fi
  done
  if [ "${left}" = 0 ]; then log "posture network domain: nothing left billing"; else return 1; fi
}

cmd_posture_down() {
  local rc=0
  cmd_posture_disconnect || log "WARN: could not stop every tunnel (make posture-disconnect)"
  network_domain_init
  network_domain_vars
  # No target selected: the destroy removes everything in state and looks up no AMI, so neither
  # POSTURE_TARGETS (absent from the backstop) nor a pinned image deregistered since can stop it.
  export TF_VAR_enabled_targets='[]'
  # always destroy (a no-op on an empty state): a state that cannot be read is not "nothing deployed"
  log "destroying the posture network domain"
  # The address ranges are pinned to the defaults with -var, which beats TF_VAR_* and any tfvars
  # file: a destroy removes what is in state whatever they are, and no setting (or one the backstop
  # never saw) may stop a teardown.
  # the backstop is disarmed only once the destroy succeeded (otherwise it is the next try); the cost
  # check runs either way, so a failed destroy still shows what is left
  if network_domain_tf destroy -auto-approve -input=false \
    -var="vpc_cidr=${POSTURE_VPC_CIDR_DEFAULT}" -var="range_vpc_cidr=${RANGE_VPC_CIDR_DEFAULT}"; then
    network_domain_disarm_backstop
    # the pins of hosts just destroyed (hosts a failed destroy left keep theirs): one left behind fails
    # safe (a host key mismatch), and the cost check must still run
    network_domain_forget_pins || log "WARN: could not remove the pins in ${NETWORK_DOMAIN_DIR}"
  else
    rc=1
    log "ERROR: the destroy failed: the backstop timer stays armed to try again; see the cost check below"
  fi
  network_domain_cost_check || rc=$?
  # last, after everything that bills: the local box can neither block nor fail the AWS teardown
  local_linux_teardown
  return "${rc}"
}

NETWORK_DOMAIN_UP_OK=0
on_posture_up_exit() {
  local rc=$?
  trap - EXIT
  [ "${NETWORK_DOMAIN_UP_OK}" = 1 ] && return 0
  if [ "${KEEP_ON_FAIL:-0}" = 1 ]; then
    log "FAILED (rc=${rc}). KEEP_ON_FAIL=1: leaving the network domain up. Inspect, then: make posture-down"
    return "${rc}"
  fi
  log "FAILED (rc=${rc}). Destroying the partial network domain to avoid orphaned billing"
  cmd_posture_down || log "WARN: cleanup incomplete: run 'make posture-down' and check the console"
  return "${rc}"
}

cmd_posture_up() {
  local selected
  # every check first: a refused setting starts nothing and tears nothing down
  network_domain_pubkey >/dev/null
  network_domain_patch_pubkey >/dev/null
  selected="$(network_domain_selected)"
  network_domain_guest_hours >/dev/null
  if [ "${selected}" != "[]" ]; then
    vpc_cidrs_resolve || return 1 # before the fail-safe: a refused range must never tear anything down
  fi
  if network_domain_local_selected; then
    local_linux_up
  elif [ "$(local_linux_mode)" = aws ] && local_linux_running; then
    log "POSTURE_LINUX=aws: removing the local Linux box (its port 127.0.0.1:${LOCAL_LINUX_PORT} is the AWS forward's)"
    local_linux_down
  fi
  if [ "${selected}" = "[]" ]; then
    log "no AWS target selected (ubuntu2404 is the local Linux box): nothing deployed on AWS"
    return 0
  fi
  log "address ranges: posture network domain VPC ${VPC_POSTURE_CIDR}, range VPC ${VPC_RANGE_CIDR}"
  network_domain_init
  network_domain_deploy_vars
  [ "${TF_VAR_enable_dns_firewall:-true}" = "false" ] \
    && log "WARNING: DNS Firewall OFF (TF_VAR_enable_dns_firewall=false): a compromised host could tunnel through DNS"
  log "deploying the posture network domain in ${REGION} as ${ROLE_ARN}"
  trap on_posture_up_exit EXIT
  network_domain_tf apply -auto-approve -input=false \
    -var="vpc_cidr=${VPC_POSTURE_CIDR}" -var="range_vpc_cidr=${VPC_RANGE_CIDR}"
  cmd_posture_provision
  cmd_posture_pin
  NETWORK_DOMAIN_UP_OK=1
  trap - EXIT
  network_domain_arm_backstop
  log "done. Next: make posture-connect, then point posture at 127.0.0.1 (see ${NETWORK_DOMAIN_DIR})"
}

cmd_posture_status() {
  network_domain_init
  if network_domain_deployed; then
    network_domain_tf output -json targets | jq -r 'to_entries[] | "\(.key)  \(.value.os)  \(.value.instance_id)  \(.value.instance_type)  \(.value.ami_name)"'
    systemctl --user is-active --quiet "${NETWORK_DOMAIN_BACKSTOP_UNIT}.timer" 2>/dev/null \
      || systemctl --user is-active --quiet "${NETWORK_DOMAIN_OLD_BACKSTOP_UNIT}.timer" 2>/dev/null \
      || log "WARNING: the network domain is up and NO backstop is armed: run 'make posture-down' when done"
  else
    log "posture network domain: not deployed"
  fi
  local pidfile
  for pidfile in "${NETWORK_DOMAIN_DIR}"/tunnel-*.pid; do
    [ -f "${pidfile}" ] && log "tunnel $(basename "${pidfile}" .pid | sed 's/^tunnel-//') (pid $(cat "${pidfile}"))"
  done
  systemctl --user list-timers "${NETWORK_DOMAIN_BACKSTOP_UNIT}.timer" "${NETWORK_DOMAIN_OLD_BACKSTOP_UNIT}.timer" \
    --no-legend 2>/dev/null || true
  local_linux_status
}

# The lab fixtures (what posture should find and fix) on the local Linux box and on every target
# deployed: Linux plant.sh, Windows plant.ps1, both over SSM Run Command. Lab hosts only: the
# fixtures make a host weaker on purpose.
cmd_posture_plant() {
  local name id os openssh role adcs cmd failed=()
  if [ "$(local_linux_mode 2>/dev/null)" != keep ] && local_linux_running; then
    log "planting on the local Linux box"
    local_linux_plant || failed+=("the local Linux box")
  fi
  network_domain_init
  if ! network_domain_deployed; then
    log "posture network domain: not deployed (nothing to plant on AWS)"
  else
    # each target on its own: one that fails never keeps the next from its fixtures
    while read -r name id os openssh role adcs; do
      case "${os}" in
        # Defender off first, and proven off, or nothing is planted: it would remove the fixtures.
        # Planting is what makes a target non-stock; an unplanted target keeps Defender on.
        windows) cmd="\$ErrorActionPreference = 'Stop'
try { & {
$(cat "${NETWORK_DOMAIN_DEFENDER_OFF}")
} } catch { Write-Output \"ERROR: \$(\$_.Exception.Message)\"; exit 1 }
& {
$(cat "${NETWORK_DOMAIN_PLANT_WINDOWS}")
}" ; log "planting on ${name} (${id}, Windows; Microsoft Defender off first)"
          ssm_run_print "${id}" AWS-RunPowerShellScript "$(ssm_params "${cmd}")" || failed+=("${name}") ;;
        ubuntu) cmd="bash -s <<'POSTURE_PLANT_EOF'
$(cat "${NETWORK_DOMAIN_PLANT_LINUX}")
POSTURE_PLANT_EOF" ; log "planting on ${name} (${id}, Linux)"
          ssm_run_print "${id}" AWS-RunShellScript "$(ssm_params "${cmd}")" || failed+=("${name}") ;;
        *) log "${name}: no fixtures for ${os} (scanned only)" ;;
      esac
    done < <(network_domain_targets)
  fi
  [ "${#failed[@]}" -eq 0 ] || { log "fixtures failed on: ${failed[*]}"; return 1; }
}
