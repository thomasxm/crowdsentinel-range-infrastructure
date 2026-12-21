# The posture demo Linux box on the operator's own machine (POSTURE_LINUX=local, the default):
# Ubuntu 24.04 with systemd and sshd, set up by provisioning/posture/linux/bootstrap.sh --local, which
# scripts/posture_local_linux.sh pipes in (nothing of posture's stays in the image). It costs nothing
# and, unlike the AWS network domain, reaches Ubuntu's mirrors, so posture can patch it. Published on
# 127.0.0.1:2324, the address the AWS ubuntu2404 forward uses, so one posture inventory serves both
# (before Docker 28 a LAN neighbour can reach that port too: README "The Linux box runs locally by default").
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ENV DEBIAN_FRONTEND=noninteractive
# systemd as PID 1, sshd, sudo (the patch account), python3 and python3-apt (Ansible's modules, as on a
# stock Ubuntu server), cron, the tools the
# bootstrap checks for; no recommended extras. Then a normal server, not a build container: Docker's
# minimal-image stubs go (the "start no service" policy-rc.d, the initctl and man stubs and their
# diversions, the unminimize notice), so a scan finds the host and its fixtures, not the image's
# plumbing. No host key is baked in: the bootstrap makes this box's own, then enables sshd (nothing
# starts it before: sshd failing for want of a key at boot would race the bootstrap).
RUN apt-get update \
 && apt-get install -y --no-install-recommends systemd systemd-sysv dbus openssh-server sudo python3 python3-apt \
      iproute2 passwd ca-certificates cron \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub \
 && rm -f /usr/sbin/policy-rc.d /usr/sbin/initctl /usr/bin/man /etc/update-motd.d/60-unminimize \
 && dpkg-divert --local --rename --remove /sbin/initctl \
 && dpkg-divert --local --rename --remove /usr/bin/man \
 && systemctl mask getty.target console-getty.service systemd-logind.service \
 && systemctl disable ssh.service ssh.socket

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
