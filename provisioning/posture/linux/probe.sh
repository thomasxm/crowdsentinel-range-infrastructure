#!/usr/bin/env bash
# Read-only checks for the range map: is each planted artefact still on this box, and still weak?
# range_tools/rangemap_probe.py sends this file with the checks appended as a here-document to
# `rangemap_probe` (docker exec for the local box, SSM Run Command on AWS), as root.
#
# A check line:  plant <TAB> index <TAB> kind <TAB> arguments...   (provisioning/posture/plants.yaml)
# A result line: R <TAB> plant <TAB> index <TAB> exists <TAB> weak <TAB> evidence
#                exists and weak are 1 or 0, or ? when this box cannot tell (the plant shows unknown).
#
# Nothing here changes the box, starts a service or runs a planted program: stat, getcap, grep,
# getent, dpkg-query/--verify, apt-cache and systemctl's read-only verbs only.
set -uo pipefail
export LC_ALL=C

RM_PLANT=""
RM_INDEX=""
RM_MADISON=""  # apt-cache madison output for every package check, read once

rm_out() {  # exists weak evidence (tabs and newlines in the evidence become spaces)
  printf 'R\t%s\t%s\t%s\t%s\t%s\n' "${RM_PLANT}" "${RM_INDEX}" "$1" "$2" \
    "$(printf '%s' "$3" | tr '\t\n\r' '   ' | cut -c1-200)"
}

rm_first() {  # the first path a glob names, or the glob itself when nothing matches
  local path
  # shellcheck disable=SC2086  # unquoted on purpose: the manifest may give a glob
  for path in $1; do printf '%s' "${path}"; return; done
  printf '%s' "$1"
}

rm_resolve() { readlink -f -- "$(rm_first "$1")" 2>/dev/null || rm_first "$1"; }

rm_mode() {  # path, octal bits that make it weak
  local f mode
  f="$(rm_resolve "$1")"
  [ -e "${f}" ] || { rm_out 0 0 "${f}: missing"; return; }
  mode="$(stat -c '%a' -- "${f}")"
  if (( 8#${mode} & 8#$2 )); then rm_out 1 1 "${f} mode ${mode}"; else rm_out 1 0 "${f} mode ${mode}"; fi
}

rm_cap() {  # path: weak while it carries any file capability
  local f caps
  f="$(rm_resolve "$1")"
  [ -e "${f}" ] || { rm_out 0 0 "${f}: missing"; return; }
  command -v getcap >/dev/null || { rm_out '?' '?' "getcap not installed"; return; }
  caps="$(getcap -- "${f}" 2>/dev/null)"
  if [ -n "${caps}" ]; then rm_out 1 1 "${caps}"; else rm_out 1 0 "${f}: no capabilities"; fi
}

rm_exists() {  # path (a glob may name it): weak while it is there
  local f
  f="$(rm_first "$1")"
  if [ -e "${f}" ]; then rm_out 1 1 "${f} present"; else rm_out 0 0 "${f}: gone"; fi
}

rm_line() {  # path, pattern, absent: weak while an active line matches pattern and none matches absent
  local f active hit
  f="$(rm_first "$1")"
  [ -e "${f}" ] || { rm_out 0 0 "${f}: gone"; return; }
  [ -r "${f}" ] || { rm_out '?' '?' "${f}: unreadable"; return; }
  active="$(grep -Ev '^[[:space:]]*(#|$)' -- "${f}" 2>/dev/null)"
  hit="$(printf '%s\n' "${active}" | grep -Em1 -- "$2")"
  if [ -z "${hit}" ]; then rm_out 1 0 "${f}: no active line matches"; return; fi
  if [ -n "${3:-}" ] && printf '%s\n' "${active}" | grep -Eq -- "$3"; then
    rm_out 1 0 "${f}: ${hit} (but also: $3)"
  else
    rm_out 1 1 "${f}: ${hit}"
  fi
}

rm_unit() {  # unit name: weak while enabled or active
  local enabled active
  [ -d /run/systemd/system ] || { rm_out '?' '?' "systemd is not running"; return; }
  systemctl cat -- "$1" >/dev/null 2>&1 || { rm_out 0 0 "$1: no unit file"; return; }
  enabled="$(systemctl is-enabled -- "$1" 2>/dev/null)"
  active="$(systemctl is-active -- "$1" 2>/dev/null)"
  case "${enabled}:${active}" in
    enabled*:* | *:active | *:activating) rm_out 1 1 "$1 ${enabled:-?}, ${active:-?}" ;;
    *) rm_out 1 0 "$1 ${enabled:-?}, ${active:-?}" ;;
  esac
}

rm_account() {  # name, check (uid0 | nopass | des)
  local entry uid hash
  entry="$(getent passwd -- "$1")" || { rm_out 0 0 "$1: no account"; return; }
  uid="$(printf '%s' "${entry}" | cut -d: -f3)"
  if [ "$2" = uid0 ]; then
    if [ "${uid}" = 0 ]; then rm_out 1 1 "$1 uid 0"; else rm_out 1 0 "$1 uid ${uid}"; fi
    return
  fi
  entry="$(getent shadow -- "$1")" || { rm_out '?' '?' "$1: shadow entry unreadable"; return; }
  hash="$(printf '%s' "${entry}" | cut -d: -f2)"
  case "$2" in
    nopass) if [ -z "${hash}" ]; then rm_out 1 1 "$1 empty password"; else rm_out 1 0 "$1 password set or locked"; fi ;;
    des) if [[ "${hash}" =~ ^[./0-9A-Za-z]{13}$ ]]; then rm_out 1 1 "$1 DES hash"; else rm_out 1 0 "$1 no DES hash"; fi ;;
    *) rm_out '?' '?' "unknown account check $2" ;;
  esac
}

rm_pkgold() {  # package: weak while older than the newest -updates/-security version apt knows
  local status installed newest version codename
  status="$(dpkg-query -W -f '${Status} ${Version}' -- "$1" 2>/dev/null)"
  case "${status}" in
    "install ok installed "*) installed="${status##* }" ;;
    *) rm_out 0 0 "$1: not installed"; return ;;
  esac
  codename="$(. /etc/os-release && printf '%s' "${VERSION_CODENAME:-}")"
  newest=""
  while read -r version; do
    if [ -z "${newest}" ] || dpkg --compare-versions "${version}" gt "${newest}"; then newest="${version}"; fi
  done < <(printf '%s\n' "${RM_MADISON}" \
    | awk -v pkg="$1" -v c="${codename}" '$1 == pkg {split($6, p, "/")} $1 == pkg && (p[1] == c "-updates" || p[1] == c "-security") {print $3}')
  if [ -n "${newest}" ] && dpkg --compare-versions "${installed}" lt "${newest}"; then
    rm_out 1 1 "$1 ${installed} < ${newest}"
  else
    rm_out 1 0 "$1 ${installed}${newest:+ (newest ${newest})}"
  fi
}

rm_dpkgmod() {  # path: weak while it differs from its package's recorded checksum
  local f package="" owned candidate
  f="$(rm_first "$1")"
  [ -e "${f}" ] || { rm_out 0 0 "${f}: gone"; return; }
  # dpkg records the path the package shipped: /lib/... on releases from before the /usr merge (jammy)
  for candidate in "${f}" "${f#/usr}" "/usr${f}"; do
    package="$(dpkg-query -S -- "${candidate}" 2>/dev/null | head -n1 | cut -d: -f1)"
    [ -z "${package}" ] || { owned="${candidate}"; break; }
  done
  [ -n "${package}" ] || { rm_out '?' '?' "${f}: no package owns it"; return; }
  if dpkg --verify -- "${package}" 2>/dev/null | awk -v f="${owned}" '$NF == f && substr($1, 3, 1) == "5" {found = 1} END {exit !found}'; then
    rm_out 1 1 "${f}: differs from ${package}"
  else
    rm_out 1 0 "${f}: matches ${package}"
  fi
}

rangemap_probe() {  # reads check lines on stdin
  local line plant index kind a1 a2 a3 packages=()
  local -a checks
  mapfile -t checks
  # one apt-cache call for every package check (one call per package takes about a second each)
  for line in "${checks[@]}"; do
    IFS=$'\t' read -r _ _ kind a1 _ <<<"${line}"
    [ "${kind}" != pkgold ] || packages+=("${a1}")
  done
  RM_MADISON=""
  [ "${#packages[@]}" -eq 0 ] || RM_MADISON="$(apt-cache madison -- "${packages[@]}" 2>/dev/null)"
  for line in "${checks[@]}"; do
    IFS=$'\t' read -r plant index kind a1 a2 a3 <<<"${line}"
    [ -n "${plant}" ] || continue
    RM_PLANT="${plant}"
    RM_INDEX="${index}"
    case "${kind}" in
      mode) rm_mode "${a1}" "${a2}" ;;
      cap) rm_cap "${a1}" ;;
      exists) rm_exists "${a1}" ;;
      line) rm_line "${a1}" "${a2}" "${a3:-}" ;;
      unit) rm_unit "${a1}" ;;
      account) rm_account "${a1}" "${a2}" ;;
      pkgold) rm_pkgold "${a1}" ;;
      dpkgmod) rm_dpkgmod "${a1}" ;;
      *) rm_out '?' '?' "unknown kind ${kind}" ;;
    esac
  done
}
