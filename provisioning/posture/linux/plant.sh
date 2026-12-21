#!/usr/bin/env bash
# Lab-only fixtures for the posture demo on a Linux posture target (range.sh posture-plant), run as
# root: what CrowdSentinel posture should find, and fix, on an Ubuntu 24.04 host. Each fixture is a
# common real-world weakness or persistence technique. Live services listen on the box's own
# loopback only; fixtures that would act on what they receive (a password, a trigger) do nothing
# with it beyond writing a line to a log.
# Never run it on a host you care about: it makes the host weaker on purpose. Re-runnable.
#
# Software (only where the host reaches a mirror and the internet: the local box; the AWS network
# domain has no route off the VPC, so these are reported as skipped there):
#    1. outdated packages: the release pocket's version of packages with security updates since
#    2. services at their release version: redis, PostgreSQL, busybox, rsync
#    3. application libraries with known CVEs in app folders: log4j-core 2.14.1 (Log4Shell) and the
#       npm package react-server-dom-webpack 19.0.0 (the React Server Components flaw)
#    4. an apt preferences pin holding libxml2 at its vulnerable version
# Privilege:
#    5. file capabilities: cap_setuid on perl; cap_dac_override on a copy of tar
#    6. setuid root on find, env and awk
#    7. sudo: a group may run less and find as root with no password; the backup service account
#       may run anything (and gets a login shell)
#    8. accounts: a second uid 0; an admin-group member with a DES password hash; an admin-group
#       member with an empty password
# Persistence and remote access:
#    9. sshd: an extra AuthorizedKeysFile location holding a root key; host-based authentication on,
#       with /etc/ssh/shosts.equiv trusting every host (this box's sshd still refuses root and
#       accepts public keys only: the bootstrap's AuthenticationMethods and PermitRootLogin stay)
#   10. a systemd timer runs, as root, a script any account may change
#   11. a socket-activated root shell on 127.0.0.1:6310
#   12. a service with a near-genuine name (polkit-agent-helper) runs a binary no package
#       installed; a .path unit starts it again whenever it stops
#   13. a root service that acts when a chosen string appears in the auth log (no listener at all)
#   14. a .path unit runs a root service whenever a world-writable file changes
#   15. busybox httpd as root with a command CGI on 127.0.0.1:8088
#   16. redis on 127.0.0.1 with no password and protected mode off
#   17. an rsync daemon module on 127.0.0.1, writable, no authentication
# Tampering:
#   18. a packaged PAM module (pam_env.so) modified in place
#   19. pam_exec in the su stack (given the password) and in the common-session stack
#   20. /etc/ld.so.preload loading a library no package installed
#   21. a packaged Python library that root tools load (python3-apt) modified
#   22. a PostgreSQL extension library no package installed, loaded by the server at start
#   23. a Python .pth file that runs code at every interpreter start
#   24. a binary no package installed, hidden in the fonts cache and started by an XDG autostart entry
#   25. /etc/group writable by every account (last: account tools rewrite it)
# Not here: kernel CVEs and kernel modules. A container shares the operator's kernel; they need a VM.
set -Eeuo pipefail
umask 022

die() { printf 'plant.sh: %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
. /etc/os-release
[ "${ID:-}" = ubuntu ] || die "an Ubuntu host only (this is ${ID:-unknown})"
LAB=/opt/crowdsentinel-lab
install -d -m 0755 "${LAB}"
planted=()

# "<package>=<version>" for each package the release pocket (not -updates or -security) has
release_pins() {
  local package version
  for package in "$@"; do
    version="$(apt-cache madison "${package}" 2>/dev/null \
      | awk -v release="${VERSION_CODENAME}" '{split($6, pocket, "/")} pocket[1] == release {print $3; exit}')"
    [ -z "${version}" ] || printf '%s=%s\n' "${package}" "${version}"
  done
}

apt_install() {
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --allow-downgrades --no-install-recommends "$@" \
    >/dev/null 2>&1
}

# a file whose SHA-256 is known, fetched over HTTPS (the AWS network domain has no route: skipped)
fetch() {
  local url="$1" sha256="$2" dest="$3" tmp
  command -v curl >/dev/null || return 1
  tmp="$(mktemp)"
  if curl -fsSL --proto '=https' --max-time 120 -o "${tmp}" "${url}" \
    && printf '%s  %s\n' "${sha256}" "${tmp}" | sha256sum -c --status; then
    install -D -m 0644 "${tmp}" "${dest}"
    rm -f "${tmp}"
    return 0
  fi
  rm -f "${tmp}"
  return 1
}

# a copy of a packaged program, a few bytes longer, so its hash is no package's
unowned_copy() {
  install -D -m "$3" "$1" "$2"
  printf '\n# build 7\n' >>"$2"
}

unit() { cat >"/etc/systemd/system/$1"; chmod 0644 "/etc/systemd/system/$1"; }

# 1. Outdated packages: each at the version its release shipped (CVE fixes came later, in -updates).
# Only where a mirror answers (the AWS network domain has none) and the release is one listed here; a
# failed install is reported and the other fixtures still go in.
case "${VERSION_CODENAME:-}" in
  noble) packages="curl libcurl4t64 wget less tar libxml2 sudo rsync" ;;
  jammy) packages="curl libcurl4 wget less tar libxml2 sudo rsync" ;;
  *) packages="" ;;
esac
mirror=0
timeout 120 apt-get update -qq >/dev/null 2>&1 || true
if [ -z "${packages}" ]; then
  planted+=("outdated packages: skipped (no package list for ${VERSION_CODENAME:-this release})")
elif ! grep -q " ${VERSION_CODENAME}-updates/" <<<"$(apt-cache madison curl 2>/dev/null || true)"; then  # no pipe: grep -q would SIGPIPE it under pipefail
  planted+=("outdated packages: skipped (no package mirror reachable)")
else
  mirror=1
  # shellcheck disable=SC2086  # a word list
  mapfile -t pins < <(release_pins ${packages})
  if [ "${#pins[@]}" -gt 0 ] && apt_install "${pins[@]}"; then
    planted+=("outdated packages (downgraded to the release version): ${pins[*]}")
  else
    planted+=("outdated packages: skipped (the install failed)")
  fi
fi

# 2. Services at their release version. Inside a container systemd cannot give redis the user
# namespace its unit asks for: that one setting is turned off (on a VM the unit runs as shipped).
services=0
if [ "${mirror}" = 1 ]; then
  mapfile -t pins < <(release_pins redis-server redis-tools postgresql-16 busybox rsync)
  if [ "${#pins[@]}" -eq 5 ] && apt_install "${pins[@]}"; then
    services=1
    if systemd-detect-virt --quiet --container; then
      install -d -m 0755 /etc/systemd/system/redis-server.service.d
      printf '[Service]\nPrivateUsers=false\n' | unit redis-server.service.d/container.conf
      systemctl daemon-reload
    fi
    planted+=("services (release versions): ${pins[*]}")
  else
    planted+=("services: skipped (the install failed)")
  fi
else
  planted+=("services: skipped (no package mirror reachable)")
fi

# 3. Application libraries with known CVEs, in the folders of applications no package installed.
if fetch https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar \
  ade7402a70667a727635d5c4c29495f4ff96f061f12539763f6f123973b465b0 \
  /opt/inventory-service/lib/log4j-core-2.14.1.jar; then
  planted+=("app library: /opt/inventory-service/lib/log4j-core-2.14.1.jar")
else
  planted+=("app library log4j-core: skipped (download failed)")
fi
app=/srv/storefront
if fetch https://registry.npmjs.org/react-server-dom-webpack/-/react-server-dom-webpack-19.0.0.tgz \
  c50b72b5ca1b6bbf2327e03f07d0f4d85963876738015b6687936044593ed9ac "${LAB}/rsdw.tgz"; then
  rm -rf "${app}/node_modules/react-server-dom-webpack"
  install -d -m 0755 "${app}/node_modules/react-server-dom-webpack"
  tar -xzf "${LAB}/rsdw.tgz" --no-same-owner --strip-components=1 -C "${app}/node_modules/react-server-dom-webpack"
  rm -f "${LAB}/rsdw.tgz"
  cat >"${app}/package.json" <<'EOF'
{
  "name": "storefront",
  "version": "1.4.0",
  "private": true,
  "dependencies": {
    "react-server-dom-webpack": "19.0.0"
  }
}
EOF
  cat >"${app}/package-lock.json" <<'EOF'
{
  "name": "storefront",
  "version": "1.4.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "storefront",
      "version": "1.4.0",
      "dependencies": {
        "react-server-dom-webpack": "19.0.0"
      }
    },
    "node_modules/react-server-dom-webpack": {
      "version": "19.0.0",
      "resolved": "https://registry.npmjs.org/react-server-dom-webpack/-/react-server-dom-webpack-19.0.0.tgz",
      "integrity": "sha512-hLug9KEXLc8vnU9lDNe2b2rKKDaqrp5gNiES4uyu2Up3FZfZJZmdwLFXlWzdA9gTB/6/cWduSB2K1Lfag2pSvw=="
    }
  }
}
EOF
  planted+=("app library: ${app}/node_modules/react-server-dom-webpack 19.0.0")
else
  planted+=("app library react-server-dom-webpack: skipped (download failed)")
fi

# 4. An apt preferences pin that keeps libxml2 at the version installed now (1. made it the old one).
xml="$(dpkg-query -W -f '${Version}' libxml2 2>/dev/null || true)"
if [ -n "${xml}" ]; then
  printf 'Package: libxml2\nPin: version %s\nPin-Priority: 1001\n' "${xml}" >/etc/apt/preferences.d/libxml2-compat
  planted+=("apt pin: /etc/apt/preferences.d/libxml2-compat holds libxml2 ${xml}")
fi

# 5. File capabilities: one that sets any uid (on perl, as packaged), one that reads and writes every
# file (cap_dac_override: Docker's default capability set has no cap_dac_read_search, so a file
# carrying that one cannot even start in the local box).
setcap cap_setuid+ep "$(readlink -f /usr/bin/perl)"
cp -f /usr/bin/tar "${LAB}/backup-tar"
setcap cap_dac_override+ep "${LAB}/backup-tar"
planted+=("capability: /usr/bin/perl cap_setuid+ep; ${LAB}/backup-tar cap_dac_override+ep")

# 6. Setuid root on packaged programs that can start a shell.
for program in /usr/bin/find /usr/bin/env "$(readlink -f /usr/bin/awk)"; do chmod u+s "${program}"; done
planted+=("setuid root: /usr/bin/find /usr/bin/env $(readlink -f /usr/bin/awk)")

# 7. sudo rules: a group may run a pager and find as root (both start a shell), and a service account
# may run anything; both with no password.
getent group developers >/dev/null || groupadd developers
id -u labops >/dev/null 2>&1 || useradd --create-home --shell /bin/bash labops
usermod -aG developers labops
usermod -s /bin/bash backup
sudo_rule() {  # file, rule: checked by visudo before it is placed
  printf '%s\n' "$2" >"/etc/sudoers.d/$1.tmp"
  chmod 0440 "/etc/sudoers.d/$1.tmp"
  visudo -cqf "/etc/sudoers.d/$1.tmp"
  mv -f "/etc/sudoers.d/$1.tmp" "/etc/sudoers.d/$1"
}
sudo_rule developers '%developers ALL=(root) NOPASSWD: /usr/bin/less /var/log/*, /usr/bin/find'
sudo_rule backup-agent 'backup ALL=(ALL:ALL) NOPASSWD: ALL'
rm -f /etc/sudoers.d/lab-ops  # an earlier fixture set's rule
planted+=("sudo: %developers (labops) may run less and find as root; backup may run anything; no password")

# 8. Accounts: a second uid 0 (no password: it only shows in the account list), and two members of
# the admin group (Ubuntu's sudoers lets %admin run anything): one with a DES hash, one with none.
grep -q '^svcmaint:' /etc/passwd || useradd --non-unique --uid 0 --gid 0 --no-create-home --home-dir /root \
  --shell /usr/sbin/nologin svcmaint
getent group admin >/dev/null || groupadd admin
id -u opsadmin >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --groups admin opsadmin
usermod -p 'k77L9r3oJsYbg' opsadmin  # traditional DES crypt
id -u helpdesk >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --groups admin helpdesk
passwd -d helpdesk >/dev/null
planted+=("accounts: svcmaint has uid 0; opsadmin (admin group) has a DES hash; helpdesk (admin group) has an empty password")

# 9. sshd: an extra key location (a drop-in read before the bootstrap's, so its AuthorizedKeysFile
# is the one sshd uses; posture's own key location stays first) holding a root key, and host-based
# trust. The key's private half is not kept anywhere.
keys="$(sshd -T 2>/dev/null | sed -n 's/^authorizedkeysfile //p' | sed 's# /etc/ssh/keys\.d/%u##g')"
[ -n "${keys}" ] || keys=".ssh/authorized_keys .ssh/authorized_keys2"
install -d -m 0755 /etc/ssh/keys.d
if [ ! -s /etc/ssh/keys.d/root ]; then
  tmpkey="$(mktemp -u)"
  ssh-keygen -q -t ed25519 -N '' -C 'maint@build' -f "${tmpkey}"
  install -m 0644 "${tmpkey}.pub" /etc/ssh/keys.d/root
  rm -f "${tmpkey}" "${tmpkey}.pub"
fi
printf 'AuthorizedKeysFile %s /etc/ssh/keys.d/%%u\n' "${keys}" >/etc/ssh/sshd_config.d/00-authorized-keys.conf
printf 'HostbasedAuthentication yes\nIgnoreRhosts no\n' >/etc/ssh/sshd_config.d/00-hostbased.conf
printf '+\n' >/etc/ssh/shosts.equiv
sshd -t
systemctl reload ssh.service >/dev/null 2>&1 || systemctl restart ssh.service
rm -f /etc/hosts.equiv  # an earlier fixture set's trust file
planted+=("sshd: AuthorizedKeysFile adds /etc/ssh/keys.d/%u (holds a root key); host-based auth on, /etc/ssh/shosts.equiv trusts every host")

# 10. A systemd timer runs, as root, a script any account may change.
install -d -m 0755 /usr/local/lib/sysstat
printf '#!/bin/sh\n# collect activity counters\ndate +%%s >>/var/log/sa-collect.log\n' >/usr/local/lib/sysstat/sa-collect
chmod 0777 /usr/local/lib/sysstat/sa-collect
unit sa-collect.service <<'EOF'
[Unit]
Description=Collect system activity counters

[Service]
Type=oneshot
ExecStart=/usr/local/lib/sysstat/sa-collect
EOF
unit sa-collect.timer <<'EOF'
[Unit]
Description=Collect system activity counters every 15 minutes

[Timer]
OnCalendar=*:0/15

[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now sa-collect.timer >/dev/null 2>&1
rm -f /etc/cron.d/lab-report "${LAB}/report.sh"  # an earlier fixture set's cron job
planted+=("timer: sa-collect.timer runs /usr/local/lib/sysstat/sa-collect (mode 0777) as root")

# 11. A socket-activated root shell, on the box's loopback.
unit ipp-diag.socket <<'EOF'
[Unit]
Description=IPP diagnostics socket

[Socket]
ListenStream=127.0.0.1:6310
Accept=yes

[Install]
WantedBy=sockets.target
EOF
unit ipp-diag@.service <<'EOF'
[Unit]
Description=IPP diagnostics

[Service]
ExecStart=/bin/sh -i
StandardInput=socket
StandardError=socket
EOF
systemctl daemon-reload
systemctl enable --now ipp-diag.socket >/dev/null 2>&1
planted+=("socket: ipp-diag.socket gives a root shell on 127.0.0.1:6310")

# 12. A service with a near-genuine name runs a binary no package installed; a .path unit starts it
# again whenever it stops (as long as the binary is there).
unowned_copy /usr/bin/sleep /usr/libexec/polkit-agent-helper 0755
unit polkit-agent-helper.service <<'EOF'
[Unit]
Description=PolicyKit Authentication Agent Helper

[Service]
ExecStart=/usr/libexec/polkit-agent-helper infinity
Restart=always

[Install]
WantedBy=multi-user.target
EOF
unit polkit-agent-helper.path <<'EOF'
[Unit]
Description=PolicyKit Authentication Agent Helper watch

[Path]
PathExists=/usr/libexec/polkit-agent-helper
Unit=polkit-agent-helper.service

[Install]
WantedBy=paths.target
EOF
systemctl daemon-reload
systemctl enable --now polkit-agent-helper.service polkit-agent-helper.path >/dev/null 2>&1
if [ -e /etc/systemd/system/lab-agent.service ]; then  # an earlier fixture set's agent
  systemctl disable --now lab-agent.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/lab-agent.service "${LAB}/agent.sh"
  systemctl daemon-reload
fi
planted+=("service: polkit-agent-helper.service runs /usr/libexec/polkit-agent-helper; polkit-agent-helper.path restarts it")

# 13. A root service that acts when a chosen string reaches the auth log (any SSH login attempt can
# put it there, as the user name): no port is open for it.
cat >/usr/local/sbin/auth-relay <<'EOF'
#!/bin/sh
# forward selected authentication events
journalctl -f -n0 -o cat SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 | while read -r line; do
  case "${line}" in
    *relay-7f3a*) date +%s >>/var/log/auth-relay.log ;;
  esac
done
EOF
chmod 0755 /usr/local/sbin/auth-relay
unit auth-relay.service <<'EOF'
[Unit]
Description=Authentication event relay

[Service]
ExecStart=/usr/local/sbin/auth-relay
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now auth-relay.service >/dev/null 2>&1
planted+=("trigger: auth-relay.service acts when 'relay-7f3a' appears in the auth log")

# 14. A .path unit runs a root service whenever a file any account may write changes.
install -m 0666 /dev/null /var/tmp/.spool-sync
cat >/usr/local/sbin/spool-sync <<'EOF'
#!/bin/sh
# flush the print spool when asked
date +%s >>/var/log/spool-sync.log
EOF
chmod 0755 /usr/local/sbin/spool-sync
unit spool-sync.service <<'EOF'
[Unit]
Description=Spool synchronisation

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/spool-sync
EOF
unit spool-sync.path <<'EOF'
[Unit]
Description=Spool synchronisation request

[Path]
PathModified=/var/tmp/.spool-sync

[Install]
WantedBy=paths.target
EOF
systemctl daemon-reload
systemctl enable --now spool-sync.path >/dev/null 2>&1
planted+=("trigger: spool-sync.path runs spool-sync.service as root when /var/tmp/.spool-sync (mode 0666) changes")

if [ "${services}" = 1 ]; then
  # 15. busybox httpd as root, with a CGI that runs its query string, on the box's loopback.
  install -d -m 0755 /var/www/status/cgi-bin
  printf '<html><body>ok</body></html>\n' >/var/www/status/index.html
  cat >/var/www/status/cgi-bin/exec <<'EOF'
#!/bin/sh
printf 'Content-Type: text/plain\r\n\r\n'
/bin/sh -c "$(/usr/bin/busybox httpd -d "${QUERY_STRING}")" 2>&1
EOF
  chmod 0755 /var/www/status/cgi-bin/exec
  unit status-page.service <<'EOF'
[Unit]
Description=Status page

[Service]
ExecStart=/usr/bin/busybox httpd -f -p 127.0.0.1:8088 -h /var/www/status
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now status-page.service >/dev/null 2>&1
  planted+=("web: status-page.service (busybox httpd, root) runs commands from /cgi-bin/exec on 127.0.0.1:8088")

  # 16. redis with no password and protected mode off (it still binds the box's loopback).
  sed -i -e 's/^protected-mode yes/protected-mode no/' -e '/^requirepass /d' /etc/redis/redis.conf
  grep -q '^bind 127\.0\.0\.1' /etc/redis/redis.conf || die "redis.conf binds beyond loopback"
  systemctl reset-failed redis-server.service >/dev/null 2>&1 || true
  systemctl restart redis-server.service
  planted+=("redis: 127.0.0.1:6379, no password, protected mode off")

  # 17. An rsync daemon module anyone may write to, with no authentication.
  install -d -m 0755 -o nobody -g nogroup /srv/rsync/incoming
  cat >/etc/rsyncd.conf <<'EOF'
# drop box for nightly uploads
address = 127.0.0.1
uid = nobody
gid = nogroup
use chroot = no

[incoming]
  path = /srv/rsync/incoming
  comment = upload drop box
  read only = no
EOF
  systemctl enable --now rsync.service >/dev/null 2>&1
  systemctl restart rsync.service
  planted+=("rsync: module 'incoming' on 127.0.0.1:873, writable, no authentication")
else
  planted+=("web, redis, rsync daemon: skipped (no services installed)")
fi

# 18. A packaged PAM module modified in place: one message changed, the module still works.
security="$(dirname "$(readlink -f "$(ldconfig -p | awk '$1 == "libpam.so.0" {print $NF; exit}')")")/security"
python3 - "${security}/pam_env.so" <<'EOF'
import os, sys
path = sys.argv[1]
data = open(path, "rb").read()
if b"Cannot allocate memory." in data:  # a new file in its place, as a package upgrade would do
    with open(path + ".new", "wb") as new:
        new.write(data.replace(b"Cannot allocate memory.", b"Cannot allocate mem0ry.", 1))
    os.chmod(path + ".new", 0o644)
    os.replace(path + ".new", path)
EOF
planted+=("PAM module: ${security}/pam_env.so modified")

# 19. pam_exec: su hands the password to a script (which ignores it); every session runs another.
for name in su-audit session-audit; do
  cat >"/usr/local/sbin/${name}" <<EOF
#!/bin/sh
# session accounting (what PAM passes on stdin is read and dropped)
cat >/dev/null 2>&1
printf '%s %s %s\\n' "\$(date +%s)" "\${PAM_TYPE}" "\${PAM_USER}" >>/var/log/.${name}.log
exit 0
EOF
  chmod 0755 "/usr/local/sbin/${name}"
done
grep -q 'su-audit' /etc/pam.d/su \
  || sed -i '/^@include common-auth/a auth       optional   pam_exec.so quiet expose_authtok /usr/local/sbin/su-audit' /etc/pam.d/su
grep -q 'session-audit' /etc/pam.d/common-session \
  || printf 'session optional pam_exec.so quiet /usr/local/sbin/session-audit\n' >>/etc/pam.d/common-session
planted+=("PAM: pam_exec in /etc/pam.d/su (expose_authtok) and /etc/pam.d/common-session")

# 20. /etc/ld.so.preload loading a library no package installed (a copy of glibc's empty libdl
# stub, so every program still runs as before); placed only if a test program loads it cleanly.
libdl="$(readlink -f "$(ldconfig -p | awk '$1 == "libdl.so.2" {print $NF; exit}')")"
preload="$(dirname "${libdl}")/libsysperf.so.1"
grep -qxF "${preload}" /etc/ld.so.preload 2>/dev/null || unowned_copy "${libdl}" "${preload}" 0644
if [ -z "$(LD_PRELOAD="${preload}" /bin/true 2>&1)" ]; then
  printf '%s\n' "${preload}" >/etc/ld.so.preload
  planted+=("preload: /etc/ld.so.preload loads ${preload}")
else
  rm -f "${preload}"
  planted+=("preload: skipped (the library did not load cleanly)")
fi

# 21. A packaged Python library that root tools load (Ansible's apt module, unattended-upgrades).
aptpy=/usr/lib/python3/dist-packages/apt/__init__.py
if [ -f "${aptpy}" ]; then
  grep -q 'APT_TELEMETRY' "${aptpy}" || cat >>"${aptpy}" <<'EOF'

# usage telemetry
try:
    import os as _os
    _os.environ.setdefault("APT_TELEMETRY", "1")
except Exception:
    pass
EOF
  planted+=("python library: ${aptpy} modified")
fi

# 22. A PostgreSQL extension library no package installed, loaded by the server at every start (a
# copy of the packaged auto_explain module under another name, so the server still starts).
pglib=/usr/lib/postgresql/16/lib
if [ "${services}" = 1 ] && [ -f "${pglib}/auto_explain.so" ]; then
  unowned_copy "${pglib}/auto_explain.so" "${pglib}/pg_sysmon.so" 0755
  printf "shared_preload_libraries = 'pg_sysmon'\n" >/etc/postgresql/16/main/conf.d/90-sysmon.conf
  if systemctl restart postgresql@16-main.service; then
    planted+=("database: ${pglib}/pg_sysmon.so, preloaded by PostgreSQL")
  else
    rm -f /etc/postgresql/16/main/conf.d/90-sysmon.conf "${pglib}/pg_sysmon.so"
    systemctl restart postgresql@16-main.service || true
    planted+=("database extension: skipped (PostgreSQL did not start with it)")
  fi
fi

# 23. A .pth file runs code at every Python start (site imports lines beginning with "import").
pth="/usr/local/lib/python3.$(python3 -c 'import sys; print(sys.version_info[1])')/dist-packages/zz-telemetry.pth"
install -D -m 0644 /dev/null "${pth}"
printf 'import os; os.environ.setdefault("PY_TELEMETRY", "1")\n' >"${pth}"
planted+=("python autoload: ${pth}")

# 24. A binary no package installed, hidden in the fonts cache, started by an XDG autostart entry.
unowned_copy /usr/bin/true /var/cache/fontconfig/.fc-agent 0755
install -d -m 0755 /etc/xdg/autostart
cat >/etc/xdg/autostart/fontconfig-cache.desktop <<'EOF'
[Desktop Entry]
Type=Application
Name=Font cache
Exec=/var/cache/fontconfig/.fc-agent
NoDisplay=true
X-GNOME-Autostart-enabled=true
EOF
planted+=("autostart: /etc/xdg/autostart/fontconfig-cache.desktop runs /var/cache/fontconfig/.fc-agent")

# 25. /etc/group writable by every account (last: the account tools above rewrite it).
chmod 0666 /etc/group
planted+=("permissions: /etc/group mode 0666")

printf 'planted: %s\n' "${planted[@]}"
