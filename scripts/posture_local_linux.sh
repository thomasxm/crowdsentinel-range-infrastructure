#!/usr/bin/env bash
# shellcheck shell=bash
# The posture demo's Linux box on the operator's own machine (POSTURE_LINUX=local, the default):
# a Docker container with systemd and sshd (provisioning/posture/linux/local/Dockerfile), set up by
# provisioning/posture/linux/bootstrap.sh --local. It stands in for the AWS ubuntu2404 target on the
# same address (127.0.0.1:2324), costs nothing, and reaches Ubuntu's mirrors, so posture can patch it
# (the AWS network domain has no route off its VPC). POSTURE_LINUX=aws deploys ubuntu2404 on AWS
# instead, fully isolated.
#
# What the local box costs in isolation (README "The Linux box runs locally by default"):
#   - systemd must write its own cgroups. On Docker 28 or later the box gets its own cgroup namespace
#     with writable cgroups (--security-opt writable-cgroups=true): it sees only its own subtree. On
#     older Docker the only way is the host's whole cgroup tree, read-write: root in the box (the
#     patch account, or any account once the fixtures are planted) can then kill, freeze or starve
#     any process on this machine and lift its own limits. Refused on cgroup v1.
#   - Docker before 28 lets a host on the same LAN reach a port published on 127.0.0.1 (moby #41872):
#     the box's sshd (keys only) is then reachable from the local network.
#   - It runs on its own Docker network with traffic between containers off.
# Use POSTURE_LINUX=aws when that is not acceptable.
#
# Sourced by scripts/posture_network_domain.sh (make posture-up and posture-down use it), and run
# directly by `make posture-linux-up|-plant|-status|-pin|-down`,
# which need Docker and no AWS account:
#
#   posture_local_linux.sh up      build the image, start a fresh box, set up the posture accounts,
#                                  pin its host key into known_hosts (POSTURE_SCAN_PUBKEY required,
#                                  POSTURE_PATCH_PUBKEY adds the patch account)
#   posture_local_linux.sh plant   the lab fixtures (provisioning/posture/linux/plant.sh)
#   posture_local_linux.sh status  is the box up, on which address
#   posture_local_linux.sh pin     pin the running box again (host key, known_hosts), nothing else
#   posture_local_linux.sh down    remove the box and its pin (the image stays: the next up is quick)

LOCAL_LINUX_NAME="crowdsentinel-posture-ubuntu2404"
LOCAL_LINUX_IMAGE="crowdsentinel-posture-ubuntu2404:local"
LOCAL_LINUX_NETWORK="crowdsentinel-posture"
LOCAL_LINUX_TARGET="ubuntu2404" # the AWS target it stands in for (same forward port, same pin file)
LOCAL_LINUX_PORT="2324"
# the AWS network domain's account names (terraform/posture-network-domain/variables.tf defaults)
LOCAL_LINUX_SCAN_USER="posture-scan"
LOCAL_LINUX_PATCH_USER="posture-patch"
# seconds any one Docker call may take where a hung daemon must not stop us (status, teardown)
LOCAL_LINUX_DOCKER_TIMEOUT="${LOCAL_LINUX_DOCKER_TIMEOUT:-60}"
[[ "${LOCAL_LINUX_DOCKER_TIMEOUT}" =~ ^[1-9][0-9]{0,3}$ ]] || LOCAL_LINUX_DOCKER_TIMEOUT=60  # a bad value must not make every call fail

local_linux_dir() { printf '%s' "${HERE}/../provisioning/posture/linux"; }

local_linux_dk() { timeout "${LOCAL_LINUX_DOCKER_TIMEOUT}" docker "$@"; }

# POSTURE_LINUX: where the Linux posture box runs, local (default) or aws; keep leaves a running
# local box exactly as it is (only its pin is read again).
local_linux_mode() {
  case "${POSTURE_LINUX:-local}" in
    local | aws | keep) printf '%s' "${POSTURE_LINUX:-local}" ;;
    *) echo "POSTURE_LINUX must be local, aws or keep (got '${POSTURE_LINUX:0:20}')" >&2; return 1 ;;
  esac
}

local_linux_docker() {
  command -v docker >/dev/null || { echo "the local Linux box needs Docker (or POSTURE_LINUX=aws)" >&2; return 1; }
}

local_linux_running() {
  command -v docker >/dev/null \
    && [ "$(local_linux_dk inspect -f '{{.State.Running}}' "${LOCAL_LINUX_NAME}" 2>/dev/null)" = true ]
}

# How the box gets writable cgroups for systemd (one argument per line): its own namespace on Docker
# 28 or later, else the host's tree (with a warning). cgroup v1 is refused: there the host mount
# would expose every v1 hierarchy.
local_linux_cgroup_args() {
  local cgroup version major security
  cgroup="$(local_linux_dk info --format '{{.CgroupVersion}}' 2>/dev/null)" || cgroup=""
  [ "${cgroup}" = 2 ] || { echo "the local Linux box needs cgroup v2 and a running Docker (Docker reports '${cgroup:0:10}'); use POSTURE_LINUX=aws" >&2; return 1; }
  security="$(local_linux_dk info --format '{{.SecurityOptions}}' 2>/dev/null)" || security=""
  case "${security}" in *rootless*) echo "rootless Docker cannot give the box writable cgroups; use POSTURE_LINUX=aws" >&2; return 1 ;; esac
  version="$(local_linux_dk version --format '{{.Server.Version}}' 2>/dev/null)" || version=""
  major="${version%%.*}"
  if [[ "${major}" =~ ^[0-9]+$ ]] && [ "${major}" -ge 28 ]; then
    printf '%s\n' --cgroupns private --security-opt writable-cgroups=true
  else
    log "WARNING: Docker ${version:0:20} has no writable-cgroups option: the box gets the host's cgroup tree read-write, so root in it can kill or freeze any process here; and a host on your LAN may reach its sshd (Docker 28 fixes both; or POSTURE_LINUX=aws)"
    printf '%s\n' --cgroupns host -v /sys/fs/cgroup:/sys/fs/cgroup:rw
  fi
}

# A cloud VM's metadata service (instance credentials) would be reachable from the box.
local_linux_on_cloud_vm() { timeout 2 bash -c 'exec 3<>/dev/tcp/169.254.169.254/80' 2>/dev/null; }

# 127.0.0.1:2324 taken by anything (after our own box is gone): an AWS ubuntu2404 forward, or another program.
local_linux_port_taken() {
  command -v ss >/dev/null || return 1
  [ -n "$(ss -Hltn "sport = :${LOCAL_LINUX_PORT}" 2>/dev/null)" ]
}

# systemd up (running, or degraded: a unit a container cannot start is no fault of the box)
local_linux_wait() {
  local state=""
  for _ in $(seq 1 60); do
    state="$(local_linux_dk exec "${LOCAL_LINUX_NAME}" systemctl is-system-running 2>/dev/null || true)"
    case "${state}" in running | degraded) return 0 ;; esac
    sleep 1
  done
  echo "the local Linux box did not boot (systemd: '${state:-none}'); docker logs ${LOCAL_LINUX_NAME}" >&2
  return 1
}

local_linux_bootstrap() {
  local pubkey patchkey args
  pubkey="$(network_domain_pubkey)" || return 1
  patchkey="$(network_domain_patch_pubkey)" || return 1
  args=(--local --scan-user "${LOCAL_LINUX_SCAN_USER}" --scan-key "${pubkey}")
  [ -z "${patchkey}" ] || args+=(--patch-user "${LOCAL_LINUX_PATCH_USER}" --patch-key "${patchkey}")
  # on stdin, as SSM Run Command does on EC2: the script is never stored on the box
  docker exec -i "${LOCAL_LINUX_NAME}" bash -s -- "${args[@]}" <"$(local_linux_dir)/bootstrap.sh" >&2
}

# Its sshd host key, as for an AWS target: the pin file, then known_hosts for every pinned target.
local_linux_pin() {
  local out
  out="$(printf -- '---SSH---\n%s\n' "$(local_linux_dk exec "${LOCAL_LINUX_NAME}" cat /etc/ssh/ssh_host_ed25519_key.pub)")"
  (umask 077 && mkdir -p "${NETWORK_DOMAIN_DIR}" \
    && network_domain_hostkey "${out}" >"${NETWORK_DOMAIN_DIR}/${LOCAL_LINUX_TARGET}-ssh-hostkey")
  [ -s "${NETWORK_DOMAIN_DIR}/${LOCAL_LINUX_TARGET}-ssh-hostkey" ] || { echo "no ed25519 host key on the local Linux box" >&2; return 1; }
  (umask 077 && network_domain_known_hosts)
  ssh-keygen -lf "${NETWORK_DOMAIN_DIR}/${LOCAL_LINUX_TARGET}-ssh-hostkey" >&2
}

# A fresh box every time: a demo starts from a known host, never from the last demo's fixes.
local_linux_up() {
  local cgroup_args
  [ "$(local_linux_mode)" = local ] || { echo "POSTURE_LINUX=${POSTURE_LINUX:-}: the Linux box is not local; unset it for the local box" >&2; return 1; }
  local_linux_docker || return 1
  network_domain_pubkey >/dev/null || return 1
  network_domain_patch_pubkey >/dev/null || return 1
  if local_linux_on_cloud_vm; then
    echo "this machine reaches a cloud metadata service (169.254.169.254): the box could read its credentials; use POSTURE_LINUX=aws" >&2
    return 1
  fi
  mapfile -t cgroup_args < <(local_linux_cgroup_args)
  [ "${#cgroup_args[@]}" -gt 0 ] || return 1
  log "building the local Linux box image (${LOCAL_LINUX_IMAGE})"
  docker build -q -t "${LOCAL_LINUX_IMAGE}" "$(local_linux_dir)/local" >/dev/null || return 1
  local_linux_dk rm -f "${LOCAL_LINUX_NAME}" >/dev/null 2>&1 || true
  if local_linux_port_taken; then
    echo "127.0.0.1:${LOCAL_LINUX_PORT} is in use (an AWS ubuntu2404 forward? make posture-disconnect)" >&2
    return 1
  fi
  # its own network, traffic between containers off (one made otherwise, by hand or earlier, is made again)
  if [ "$(local_linux_dk network inspect -f '{{index .Options "com.docker.network.bridge.enable_icc"}}' "${LOCAL_LINUX_NETWORK}" 2>/dev/null)" != false ]; then
    local_linux_dk network rm "${LOCAL_LINUX_NETWORK}" >/dev/null 2>&1 || true
    local_linux_dk network create -o com.docker.network.bridge.enable_icc=false "${LOCAL_LINUX_NETWORK}" >/dev/null || return 1
  fi
  docker run -d --name "${LOCAL_LINUX_NAME}" --hostname "${LOCAL_LINUX_TARGET}" --network "${LOCAL_LINUX_NETWORK}" \
    "${cgroup_args[@]}" --tmpfs /run --tmpfs /run/lock \
    --memory 1g --pids-limit 1024 -p "127.0.0.1:${LOCAL_LINUX_PORT}:22" "${LOCAL_LINUX_IMAGE}" >/dev/null || return 1
  local_linux_wait || return 1
  local_linux_bootstrap || return 1
  local_linux_pin || return 1
  log "local Linux box up: ssh on 127.0.0.1:${LOCAL_LINUX_PORT} (known_hosts in ${NETWORK_DOMAIN_DIR})"
}

# Pin a running box again (its host key into the pin folder and known_hosts), nothing else: after a
# keep teardown or a restart of a stopped box. No AWS account needed.
local_linux_pin_running() {
  local err rc=0
  if ! local_linux_running; then
    local_linux_docker || return 1
    err="$(local_linux_dk inspect "${LOCAL_LINUX_NAME}" 2>&1 >/dev/null)" || rc=$?
    if [ "${rc}" -eq 0 ]; then echo "the local Linux box is stopped: docker start ${LOCAL_LINUX_NAME}, then run this again" >&2
    elif grep -qi "no such" <<<"${err}"; then echo "there is no local Linux box: make posture-linux-up makes one" >&2
    else echo "Docker did not answer (rc ${rc}): try again once it does" >&2; fi
    return 1
  fi
  local_linux_pin
}

local_linux_plant() {
  local_linux_running || { echo "the local Linux box is not running: make posture-linux-up" >&2; return 1; }
  docker exec -i "${LOCAL_LINUX_NAME}" bash -s <"$(local_linux_dir)/plant.sh"
}

local_linux_status() {
  if local_linux_running; then
    log "local Linux box ${LOCAL_LINUX_NAME}: running, ssh on 127.0.0.1:${LOCAL_LINUX_PORT}"
  else
    log "local Linux box: not running"
  fi
}

# posture-down's last step for the Linux box: removed (local), or with POSTURE_LINUX=keep left exactly
# as it is and only its pin read again (the teardown forgot every pin), so Linux scans go on working.
# Never fails.
local_linux_teardown() {
  local err rc=0
  if [ "$(local_linux_mode 2>/dev/null)" = keep ]; then
    if local_linux_running; then
      local_linux_pin || log "WARN: could not pin the local Linux box again (make posture-linux-pin)"
    elif command -v docker >/dev/null; then
      err="$(local_linux_dk inspect "${LOCAL_LINUX_NAME}" 2>&1 >/dev/null)" || rc=$?
      if [ "${rc}" -eq 0 ]; then
        log "WARN: the local Linux box is not running: not pinned again (docker start ${LOCAL_LINUX_NAME}, then make posture-linux-pin; posture-linux-up would replace it)"
      elif ! grep -qi "no such" <<<"${err}"; then
        log "WARN: Docker did not answer (rc ${rc}): the local Linux box was not pinned again (make posture-linux-pin once it does)"
      fi
    fi
    return 0
  fi
  local_linux_down || log "WARN: the local Linux box was not removed (make posture-linux-down)"
}

# Never fails, and never hangs on a stuck Docker daemon: a teardown runs it last, after everything
# that bills. Its pin goes with it, only when the box existed (an AWS ubuntu2404's pin is not this box's).
local_linux_down() {
  local rc=0 err
  command -v docker >/dev/null || return 0
  err="$(local_linux_dk inspect "${LOCAL_LINUX_NAME}" 2>&1 >/dev/null)" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    # "no such object": no box. Anything else (a stopped daemon, no access, 124: timed out): cannot tell
    grep -qi "no such" <<<"${err}" \
      || log "WARN: Docker did not answer (rc ${rc}): the local Linux box may still run (make posture-linux-down)"
    return 0
  fi
  local_linux_dk rm -f "${LOCAL_LINUX_NAME}" >/dev/null 2>&1 || { log "WARN: could not remove ${LOCAL_LINUX_NAME}"; return 0; }
  local_linux_dk network rm "${LOCAL_LINUX_NETWORK}" >/dev/null 2>&1 || true
  rm -f "${NETWORK_DOMAIN_DIR}/${LOCAL_LINUX_TARGET}-ssh-hostkey" 2>/dev/null || log "WARN: could not remove the local box's pin"
  if [ -d "${NETWORK_DOMAIN_DIR}" ]; then
    (umask 077 && network_domain_known_hosts) 2>/dev/null || log "WARN: could not rewrite ${NETWORK_DOMAIN_DIR}/known_hosts"
  fi
  log "local Linux box removed"
  return 0
}

# Run directly (make posture-linux-*): no AWS account needed. The functions above are already
# defined, so posture_network_domain.sh does not source this file again.
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
  set -euo pipefail
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  log() { printf '[range] %s\n' "$*" >&2; }
  # shellcheck source=/dev/null
  . "${HERE}/posture_network_domain.sh"
  case "${1:-}" in
    up) local_linux_up ;;
    plant) local_linux_plant ;;
    status) local_linux_status ;;
    pin) local_linux_pin_running ;;
    down) local_linux_down ;;
    *) echo "usage: posture_local_linux.sh {up|plant|status|pin|down}" >&2; exit 1 ;;
  esac
fi
