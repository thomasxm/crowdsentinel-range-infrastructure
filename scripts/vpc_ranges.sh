#!/usr/bin/env bash
# The two VPCs' address ranges (README "Address ranges"), sourced by range.sh (which sets ACCOUNT, STATE_BUCKET,
# RANGE_STATE_KEY, log, RANGE_VPC_CIDR, POSTURE_VPC_CIDR and their *_DEFAULT values; the posture
# script sets NETWORK_DOMAIN_STATE_KEY). The state keys are the backends' own, so the guard reads
# exactly the state Terraform will use.
#
# A VPC that is up keeps its range, read from its Terraform state; a new one takes the setting, else
# the default. Both ranges are checked before anything deploys or a fail-safe teardown is armed, so a
# mistyped range changes nothing. Any doubt about what is deployed stops the deploy: applying a
# different range would replace a running VPC.

# The CIDR of a deployed root's VPC (each root has exactly one), read from its state object in the
# state bucket. Empty only when there is no state object (404), an empty one (as Terraform reads it)
# or a state with no VPC. Anything else fails: no jq, access denied, a network error, JSON that is
# not Terraform state, a VPC with no readable range, or VPCs with more than one distinct range.
deployed_vpc_cidr() { # <state key>
  command -v jq >/dev/null 2>&1 || { log "jq is required to read the deployed address ranges"; return 1; }
  local err state rc=0
  err="$(mktemp)"
  state="$(aws s3 cp --expected-bucket-owner "${ACCOUNT}" "s3://${STATE_BUCKET}/$1" - 2>"${err}")" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    if grep -q '(404)' "${err}"; then
      rm -f "${err}"
      return 0 # no state object: nothing deployed from it
    fi
    log "cannot read s3://${STATE_BUCKET}/$1 to find the deployed address range: $(grep -v -e FutureWarning -e warnings.warn "${err}" | tail -c 300)"
    rm -f "${err}"
    return 1
  fi
  rm -f "${err}"
  [ -n "${state}" ] || return 0
  printf '%s' "${state}" | jq -r '
    if type == "object" and (.version | type) == "number" and (.resources | type) == "array" then
      [.resources[] | select(.mode == "managed" and .type == "aws_vpc") | .instances[]? | .attributes.cidr_block] | unique
    else error("not Terraform state") end
    | if length > 1 or any(.[]; type != "string") then error("not exactly one VPC") else (first // "") end' || {
    log "the state s3://${STATE_BUCKET}/$1 is not Terraform state with at most one VPC: stopping rather than guess"
    return 1
  }
}

# A VPC that is up keeps its range: a setting that differs from it is refused, since it would plan
# a new VPC. A new VPC takes the setting, else the default.
vpc_cidr_choose() { # <deployed or empty> <setting or empty> <default> <setting name>
  local deployed="$1" wanted="$2" default="$3" name="$4"
  if [ -n "${deployed}" ]; then
    if [ -n "${wanted}" ] && [ "${wanted}" != "${deployed}" ]; then
      log "refusing: that VPC is up with ${deployed}, not ${name}=${wanted}. Tear it down first, or leave ${name} unset"
      return 1
    fi
    printf '%s\n' "${deployed}"
  else
    printf '%s\n' "${wanted:-${default}}"
  fi
}

# The rules of both roots' variables.tf: a canonical private (RFC 1918) IPv4 /16 to /20 each, not
# overlapping. Terraform checks them again.
vpc_cidrs_check() { # <range VPC range> <posture network domain VPC range>
  python3 -I - "$1" "$2" <<'PY'
import ipaddress
import sys

PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
nets = []
for what, value in zip(("range VPC (RANGE_VPC_CIDR)", "posture network domain VPC (POSTURE_VPC_CIDR)"), sys.argv[1:3]):
    try:
        net = ipaddress.IPv4Network(value)
    except ValueError:
        net = None
    if net is None or str(net) != value:
        sys.exit(f"[range] the {what} range {value!r} is not an IPv4 network with no host bits set (for example 10.70.0.0/16)")
    if not 16 <= net.prefixlen <= 20:
        sys.exit(f"[range] the {what} range {value} must be a /16 to /20")
    if not any(net.subnet_of(p) for p in PRIVATE):
        sys.exit(f"[range] the {what} range {value} must be private (RFC 1918): inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16")
    nets.append(net)
if nets[0].overlaps(nets[1]):
    sys.exit(f"[range] the range VPC ({nets[0]}) and the posture network domain VPC ({nets[1]}) must not overlap")
PY
}

# The guard reads each root's default-workspace state: a selected workspace would have Terraform use
# another state object, so it is refused rather than guessed.
vpc_default_workspace_only() {
  local dir ws
  if [ -n "${TF_WORKSPACE:-}" ] && [ "${TF_WORKSPACE}" != "default" ]; then
    log "refusing: TF_WORKSPACE=${TF_WORKSPACE}; the range deploys only from the default workspace"
    return 1
  fi
  for dir in "${TFDIR}" "${NETWORK_DOMAIN_TFDIR}"; do
    ws="$(cat "${dir}/.terraform/environment" 2>/dev/null || true)"
    if [ -n "${ws}" ] && [ "${ws}" != "default" ]; then
      log "refusing: ${dir} has workspace ${ws} selected; the range deploys only from the default workspace"
      return 1
    fi
  done
}

# Sets VPC_RANGE_CIDR and VPC_POSTURE_CIDR for a deploy, or fails before anything is created. Each
# step is its own assignment: a failure inside a nested $() would be lost.
vpc_cidrs_resolve() {
  local deployed
  vpc_default_workspace_only || return 1
  deployed="$(deployed_vpc_cidr "${RANGE_STATE_KEY}")" || return 1
  VPC_RANGE_CIDR="$(vpc_cidr_choose "${deployed}" "${RANGE_VPC_CIDR}" "${RANGE_VPC_CIDR_DEFAULT}" RANGE_VPC_CIDR)" || return 1
  deployed="$(deployed_vpc_cidr "${NETWORK_DOMAIN_STATE_KEY}")" || return 1
  VPC_POSTURE_CIDR="$(vpc_cidr_choose "${deployed}" "${POSTURE_VPC_CIDR}" "${POSTURE_VPC_CIDR_DEFAULT}" POSTURE_VPC_CIDR)" || return 1
  vpc_cidrs_check "${VPC_RANGE_CIDR}" "${VPC_POSTURE_CIDR}"
}
