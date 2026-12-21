#!/bin/sh
# Starts the range map heartbeat (watch.sh, passed as $1) on a Linux box: under bash
# when the box has it, as root when $2 is 1 and passwordless sudo is there (the plant check reads
# root-only files). Without root the heartbeat still runs; the plants are then checked by Run Command.
if command -v bash >/dev/null 2>&1; then rm_sh='bash'; else rm_sh='sh'; fi
if [ "${2:-0}" = 1 ] && [ "$(id -u)" != 0 ] && sudo -n true 2>/dev/null; then
  # the script on stdin, not as an argument: sudo logs its command line, and this one is 13 KB
  printf '%s\n' "$1" | sudo -n "${rm_sh}" -s
  exit $?
fi
exec "${rm_sh}" -c "$1"
