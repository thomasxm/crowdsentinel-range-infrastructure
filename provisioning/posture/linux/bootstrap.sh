#!/usr/bin/env bash
# Posture network domain Linux target bootstrap (Ubuntu 24.04), run as root by SSM Run Command
# (scripts/posture_network_domain.sh posture-provision). Design:
# docs/plans/2026-11-14-posture-network-domain-design.md. Offline: it installs and downloads nothing
# (the network domain has no route off the VPC). Re-runnable.
#
#   - scan account: key only, unprivileged; the key is root-owned, outside the home directory
#   - patch account (only with --patch-key): key only, NOPASSWD sudo (posture's patch identity)
#   - sshd on 127.0.0.1 only: keys only, only those accounts, no forwarding
#   - instance metadata refused to both accounts (nftables, by uid): with the instance role's
#     credentials an account could read Run Command traffic and forge what posture-pin fetches.
#     This stops the accounts, not root: the patch account is root through sudo, and so is anyone
#     who gains root on this deliberately unpatched host (who controls what it reports anyway)
#   - automatic updates off: posture is what patches this host
#   - powers itself off --safety-hours after each boot
#   - /var/lib/posture-target/ready on success, error.txt on failure (read by posture-pin)
#
# Usage: bootstrap.sh --scan-user U --scan-key 'ssh-ed25519 ...' [--patch-user U --patch-key K]
#                     (--safety-hours N | --local)
#
# --local: the demo box on the operator's machine (POSTURE_LINUX=local, a container from
# provisioning/posture/linux/local/Dockerfile): no instance metadata to refuse, sshd on the container's
# own interface (Docker publishes it on the operator's 127.0.0.1; before Docker 28 a LAN neighbour can
# reach that too, see scripts/posture_local_linux.sh), no safety power-off (posture-down
# removes the container).
set -Eeuo pipefail  # -E: the ERR trap fires inside functions too
umask 022

STATE=/var/lib/posture-target
KEYS=/etc/ssh/posture_authorized_keys
SSHD_DROPIN=/etc/ssh/sshd_config.d/00-posture-target.conf
NFT_RULES=/etc/posture-target/imds.nft
USER_RE='^[a-z][a-z0-9-]{2,19}$'
KEY_RE='^ssh-ed25519 [A-Za-z0-9+/=]{68}( [A-Za-z0-9@._-]{1,64})?$'

mkdir -p "${STATE}"
rm -f "${STATE}/ready" "${STATE}/error.txt"
fail() {
  local rc=$? line="$1"
  printf 'bootstrap.sh line %s: exit %s\n' "${line}" "${rc}" >"${STATE}/error.txt"
  exit "${rc}"
}
trap 'fail ${LINENO}' ERR
die() { printf '%s\n' "$*" | tee "${STATE}/error.txt" >&2; exit 1; }

scan_user="" scan_key="" patch_user="" patch_key="" hours="" is_local=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --scan-user) scan_user="${2:-}"; shift 2 ;;
    --scan-key) scan_key="${2:-}"; shift 2 ;;
    --patch-user) patch_user="${2:-}"; shift 2 ;;
    --patch-key) patch_key="${2:-}"; shift 2 ;;
    --safety-hours) hours="${2:-}"; shift 2 ;;
    --local) is_local=1; shift ;;
    *) die "unknown argument: ${1:0:40}" ;;
  esac
done
[[ "${scan_user}" =~ ${USER_RE} ]] || die "--scan-user: 3-20 lower-case letters, digits or hyphens"
[[ "${scan_key}" =~ ${KEY_RE} ]] || die "--scan-key: one ssh-ed25519 public key line"
if [ -n "${patch_key}${patch_user}" ]; then
  [[ "${patch_user}" =~ ${USER_RE} ]] || die "--patch-user: 3-20 lower-case letters, digits or hyphens"
  [[ "${patch_key}" =~ ${KEY_RE} ]] || die "--patch-key: one ssh-ed25519 public key line"
  [ "${patch_user}" != "${scan_user}" ] || die "--patch-user must differ from --scan-user"
  [ "$(cut -d' ' -f2 <<<"${patch_key}")" != "$(cut -d' ' -f2 <<<"${scan_key}")" ] || die "the patch key must differ from the scan key"
fi
if [ "${is_local}" = 1 ]; then
  [ -z "${hours}" ] || die "--local takes no --safety-hours: posture-down removes the container"
  # never on an EC2 target by mistake: --local drops the metadata rule and listens beyond loopback
  systemd-detect-virt --container --quiet || die "--local runs only inside the local box's container"
else
  [[ "${hours}" =~ ^[0-9]{1,2}$ ]] && [ "${hours}" -ge 1 ] && [ "${hours}" -le 24 ] || die "--safety-hours: 1-24"
fi
listen=127.0.0.1
[ "${is_local}" = 0 ] || listen=0.0.0.0  # the container's own interface: Docker publishes it on 127.0.0.1
tools="sshd visudo useradd ss systemctl"
[ "${is_local}" = 1 ] || tools="nft ${tools}"
for tool in ${tools}; do
  command -v "${tool}" >/dev/null || die "missing ${tool}: this script installs nothing"
done
# An existing system account (uid < 1000: root and the daemons) is never turned into a posture account.
for user in "${scan_user}" ${patch_user:+"${patch_user}"}; do
  uid="$(id -u "${user}" 2>/dev/null || echo none)"
  [ "${uid}" = none ] || [ "${uid}" -ge 1000 ] || die "${user} is a system account (uid ${uid}): refusing it"
done

# An account that logs in with a key only, `restrict`ed: no forwarding, no terminal (CrowdSentinel
# posture asks for none; it never answers a sudo prompt). '*' is no valid password but, unlike useradd's '!',
# not "locked", which sshd would refuse even for a key. The key lives in a root-owned file, so
# the account cannot add its own.
ensure_account() {
  local user="$1" key="$2" options="$3"
  id -u "${user}" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash --user-group "${user}"
  usermod --password '*' "${user}"
  install -d -m 0755 -o root -g root "${KEYS}"
  printf '%s %s\n' "${options}" "${key}" >"${KEYS}/${user}.tmp"
  chmod 0644 "${KEYS}/${user}.tmp"
  mv -f "${KEYS}/${user}.tmp" "${KEYS}/${user}"
}

ensure_account "${scan_user}" "${scan_key}" restrict
allowed="${scan_user}"
rm -f /etc/sudoers.d/posture-target
if [ -n "${patch_user}" ]; then
  ensure_account "${patch_user}" "${patch_key}" restrict
  allowed="${allowed} ${patch_user}"
  printf '%s ALL=(root) NOPASSWD: ALL\n' "${patch_user}" >/etc/sudoers.d/posture-target.tmp
  chmod 0440 /etc/sudoers.d/posture-target.tmp
  visudo -cqf /etc/sudoers.d/posture-target.tmp
  mv -f /etc/sudoers.d/posture-target.tmp /etc/sudoers.d/posture-target
fi
# keys of accounts dropped since an earlier run
for file in "${KEYS}"/*; do
  [ -e "${file}" ] || continue
  case " ${allowed} " in *" $(basename "${file}") "*) ;; *) rm -f "${file}" ;; esac
done

# Instance metadata: refused to the posture accounts by uid. root (the SSM agent) is unaffected.
# (Not on the local box: posture_local_linux.sh refuses to start it on a machine that reaches one.)
uids="$(for user in ${allowed}; do id -u "${user}"; done | paste -sd, -)"
if [ "${is_local}" = 0 ]; then
mkdir -p "$(dirname "${NFT_RULES}")"
cat >"${NFT_RULES}" <<EOF
table inet posture_imds
delete table inet posture_imds
table inet posture_imds {
  chain output {
    type filter hook output priority filter; policy accept;
    meta skuid { ${uids} } ip daddr 169.254.169.254 reject
    meta skuid { ${uids} } ip6 daddr fd00:ec2::254 reject
  }
}
EOF
nft -c -f "${NFT_RULES}"
cat >/etc/systemd/system/posture-imds-block.service <<EOF
[Unit]
Description=Posture network domain: refuse instance metadata to the posture accounts
After=local-fs.target
Before=network-pre.target ssh.socket ssh.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$(command -v nft) -f ${NFT_RULES}

[Install]
WantedBy=multi-user.target
EOF
fi

# sshd: first value wins, and sshd_config includes sshd_config.d/*.conf at its top, so this
# file's settings override the image's. ListenAddress feeds Ubuntu's ssh.socket generator too.
cat >"${SSHD_DROPIN}.tmp" <<EOF
# posture network domain target (provisioning/posture/linux/bootstrap.sh)
ListenAddress ${listen}
AddressFamily inet
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers ${allowed}
AuthorizedKeysFile ${KEYS}/%u
DisableForwarding yes
PermitTunnel no
PermitUserRC no
MaxAuthTries 3
EOF
mv -f "${SSHD_DROPIN}.tmp" "${SSHD_DROPIN}"
mkdir -p /run/sshd
# the local box's image has no host key and starts no sshd: this box makes its own key, then enables
# sshd (on EC2 the image's first boot did both)
if [ "${is_local}" = 1 ]; then
  [ -s /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -q -A
  systemctl enable --quiet ssh.service
fi
sshd -t
[ "$(sshd -T | grep '^listenaddress ')" = "listenaddress ${listen}:22" ] || die "sshd would listen beyond ${listen}:22"

# Automatic updates off: posture finds and applies this host's updates.
cat >/etc/apt/apt.conf.d/99posture-target <<'EOF'
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "0";
EOF
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || true

# Safety stop: power off this long after every boot (EC2 then stops the instance). Not locally.
if [ "${is_local}" = 0 ]; then
cat >/etc/systemd/system/posture-safety-stop.service <<'EOF'
[Unit]
Description=Posture network domain: safety power-off

[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl poweroff
EOF
cat >/etc/systemd/system/posture-safety-stop.timer <<EOF
[Unit]
Description=Posture network domain: power off ${hours} h after boot

[Timer]
OnBootSec=${hours}h
AccuracySec=1min

[Install]
WantedBy=timers.target
EOF
fi

systemctl daemon-reload
if [ "${is_local}" = 0 ]; then
  systemctl enable posture-imds-block.service posture-safety-stop.timer >/dev/null 2>&1
  systemctl restart posture-imds-block.service
  systemctl restart posture-safety-stop.timer
fi
if systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
  systemctl stop ssh.service ssh.socket
  systemctl start ssh.socket
else
  systemctl restart ssh.service
fi

# Proof, not hope: only ${listen}:22 listens for SSH, and (on EC2) the metadata rule is loaded.
listeners="$(ss -Hltn 'sport = :22' | awk '{print $4}' | sort -u | paste -sd' ' -)"
[ "${listeners}" = "${listen}:22" ] || die "SSH listens on '${listeners}', expected ${listen}:22 only"
[ "${is_local}" = 1 ] || nft list table inet posture_imds | grep -q 'ip daddr 169.254.169.254 reject' || die "metadata rule not loaded"
[ -s /etc/ssh/ssh_host_ed25519_key.pub ] || die "no ed25519 host key"

date -u '+%Y-%m-%dT%H:%M:%SZ' >"${STATE}/ready"
if [ "${is_local}" = 1 ]; then
  printf 'posture target ready (local): accounts %s; sshd %s:22\n' "${allowed}" "${listen}"
else
  printf 'posture target ready: accounts %s; sshd 127.0.0.1:22; metadata refused to uids %s; power-off %s h after boot\n' \
    "${allowed}" "${uids}" "${hours}"
fi
