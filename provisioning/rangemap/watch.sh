#!/bin/sh
# Range map heartbeat for a Linux box. It runs for as long as the map holds a session to
# the box open (docker exec for the local box, an SSM Session Manager session on AWS) and reports in
# the way a C2 implant does: a line every RM_BEAT seconds, so the map sees a box stop the moment
# the lines stop.
#
# range_tools/rangemap_watch.py fills in the __RANGEMAP_*__ placeholders and starts it through
# launch.sh. Output, one tab-separated line each:
#   RMHB <epoch> <ready|setup|failed> [why]  setup state: the box's ready or error.txt file in
#                                       RM_DIR, and error.txt's first line when it failed
#   RMPROBE <epoch> / ... / RMPROBE_END the plant check's answers (probe.sh), when they changed
#   RMSAME <epoch>                      the plant check ran and its answers did not change
#   RMNOTE <text>                       why the plants are not checked from here; or "busy: plant
#                                       check deferred", then "plant check resumed"
#
# Under bash the heartbeat starts no program at all (printf and read are builtins, the pause is a
# timed read): the range's SIEM records every program started on its hosts, and a heartbeat must
# not fill it. When RM_STDIN is 1 (docker exec) the map holds this loop's stdin open and the pause
# reads it, so the loop ends the moment the map goes; over SSM, whose commands get no stdin, it
# reads an unlinked FIFO and the map ends the session instead. It changes nothing on the box and
# ends after RM_MAX seconds at the latest; the map then opens a new session.
#
# The plant check (as root, under bash) runs every RM_PROBE_SECONDS, at the lowest CPU and disk
# priority (nice 19, and ionice idle where the box's ionice takes it), in the background: heartbeats
# keep coming while it runs, and its answers are sent on the first heartbeat after it ends. One that
# runs past RM_CHECK_MAX is stopped, with what it started, and answers nothing that time. While the
# box is busy (its 1-minute load, read every RM_LOAD_EVERY seconds, at or above its CPU count) the
# checks wait, said once ("busy: plant check deferred"), except one every RM_BUSY_MAX seconds; they
# resume, said once, when the load drops.
# shellcheck disable=SC3045  # printf -v, read -t/-u/-n run only under bash (the BASH_VERSION branch)

RM_BEAT=2
RM_MAX=3300
RM_PROBE_SECONDS='__RANGEMAP_PROBE_SECONDS__'
RM_CHECK_MAX='__RANGEMAP_CHECK_MAX__'
RM_BUSY_MAX='__RANGEMAP_BUSY_MAX__'
RM_LOAD_EVERY='__RANGEMAP_LOAD_EVERY__'
RM_LOADAVG='__RANGEMAP_LOADAVG__'
RM_DIR='__RANGEMAP_READY_DIR__'
RM_HAS_PROBE='__RANGEMAP_HAS_PROBE__'
RM_STDIN='__RANGEMAP_STDIN__'

rm_probe() { # the plant check: bash reading the here-document, at RM_LOW's priority
  # shellcheck disable=SC2086  # RM_LOW is a command prefix, split into words on purpose
  ${RM_LOW} bash -s <<'RANGEMAP_PROBE_EOF'
__RANGEMAP_PROBE__
RANGEMAP_PROBE_EOF
}

rm_fifo=""
if [ -n "${BASH_VERSION:-}" ] && [ "${RM_STDIN}" = 1 ]; then
  rm_now() { printf -v RM_NOW '%(%s)T' -1; }
  rm_nap() { # times out (status above 128) while the map is there; end of input: it has gone
    read -r -t "${RM_BEAT}" _
    [ $? -gt 128 ] || exit 0
  }
elif [ -n "${BASH_VERSION:-}" ] && rm_fifo="$(mktemp -u)" && mkfifo -m 600 "${rm_fifo}" 2>/dev/null; then
  exec 3<>"${rm_fifo}"
  rm -f "${rm_fifo}"
  rm_now() { printf -v RM_NOW '%(%s)T' -1; }
  rm_nap() { read -r -t "${RM_BEAT}" -u 3 _ || :; }
else
  rm_now() { RM_NOW="$(date +%s)"; }
  rm_nap() { sleep "${RM_BEAT}"; }
fi

RM_ROOT=0
if [ "${RM_HAS_PROBE}" = 1 ]; then
  if [ -z "${BASH_VERSION:-}" ]; then
    printf 'RMNOTE\tno bash here: plants are checked by Run Command\n'
  elif [ "$(id -u)" = 0 ]; then
    RM_ROOT=1
  else
    printf 'RMNOTE\tnot root here: plants are checked by Run Command\n'
  fi
fi

rm_cpus() { # RM_CPUS: the box's CPU count (1 when it cannot tell)
  RM_CPUS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null)"
  case "${RM_CPUS}" in '' | 0 | *[!0-9]*) RM_CPUS=1 ;; esac
}

rm_busy_rc=1 # the last reading: 0 busy, 1 not busy (or the load unknown)
rm_busy_at=""
rm_busy() { # true when the 1-minute load is at or above the CPU count (read every RM_LOAD_EVERY)
  if [ -n "${rm_busy_at}" ] && [ $((RM_NOW - rm_busy_at)) -lt "${RM_LOAD_EVERY}" ]; then
    return "${rm_busy_rc}"
  fi
  rm_busy_at="${RM_NOW}"
  rm_load=""
  if [ -r "${RM_LOADAVG}" ]; then
    read -r rm_load _ <"${RM_LOADAVG}" || :
  fi
  rm_load="${rm_load%%.*}"
  rm_busy_rc=1
  case "${rm_load}" in '' | *[!0-9]*) ;; *) [ "${rm_load}" -lt "${RM_CPUS}" ] || rm_busy_rc=0 ;; esac
  return "${rm_busy_rc}"
}

rm_kids() { # the processes $1 started (/proc; pgrep where the kernel does not list children)
  if [ -r "/proc/$1/task/$1/children" ]; then
    cat "/proc/$1/task/"*/children 2>/dev/null
  else
    pgrep -P "$1" 2>/dev/null
  fi
}

rm_stop_tree() { # end $1 and everything it started, deepest first (a stopped shell starts nothing)
  kill -STOP "$1" 2>/dev/null || return 0
  for rm_kid in $(rm_kids "$1"); do rm_stop_tree "${rm_kid}"; done
  kill -TERM "$1" 2>/dev/null
  kill -CONT "$1" 2>/dev/null
}

rm_job=""      # the subshell running the check (its pid), until it is collected
rm_probe_at="" # when the last check started
rm_waiting=0   # 1 while this session holds checks back for a busy box (it has said so)

# A check writes its answers to one file and, last of all, a byte to another; both are unlinked
# as soon as they are open (fd 6 and 8 read them). Until that byte is there the check has not
# ended, so its pid is still the check's own when it is stopped.
rm_start() {
  rm_probe_at="${RM_NOW}"
  rm_answers="$(mktemp 2>/dev/null)" || rm_answers=""
  rm_done="$(mktemp 2>/dev/null)" || rm_done=""
  if [ -z "${rm_answers}" ] || [ -z "${rm_done}" ]; then
    rm -f "${rm_answers}" "${rm_done}" 2>/dev/null
    printf 'RMNOTE\tplant check skipped: no temporary file here\n'
    return 0
  fi
  # shellcheck disable=SC2094  # each file opened for writing and for reading back, on purpose
  exec 5>"${rm_answers}" 6<"${rm_answers}" 7>"${rm_done}" 8<"${rm_done}"
  rm -f "${rm_answers}" "${rm_done}"
  (
    exec 6<&- 8<&-
    rm_probe >&5 2>/dev/null 7>&-
    printf 'x' >&7
  ) &
  rm_job=$!
  exec 5>&- 7>&-
}

rm_ended() { IFS= read -r -n 1 _ <&8; } # the check's last byte is there

rm_close() { # forget the check (its subshell has been waited for)
  exec 6<&- 8<&-
  rm_job=""
}

rm_collect() { # once the check has ended, its answers or that they did not change; past
  # RM_CHECK_MAX, stop it with what it started: no answers this time
  [ -n "${rm_job}" ] || return 0
  if rm_ended; then
    wait "${rm_job}" 2>/dev/null
    rm_out="$(cat <&6)"
    rm_close
    if [ "${rm_out}" = "${rm_last}" ]; then
      printf 'RMSAME\t%s\n' "${rm_probe_at}"
    else
      rm_last="${rm_out}"
      printf 'RMPROBE\t%s\n%s\nRMPROBE_END\n' "${rm_probe_at}" "${rm_out}"
    fi
  elif [ $((RM_NOW - rm_probe_at)) -ge "${RM_CHECK_MAX}" ]; then
    rm_stop_tree "${rm_job}"
    wait "${rm_job}" 2>/dev/null
    rm_close
  fi
}

rm_due() { # start the check when it is due; on a busy box hold it back, but the first one and one
  # every RM_BUSY_MAX run anyway (still held back: no "resumed" until the load drops)
  [ -z "${rm_job}" ] || return 0
  if [ -n "${rm_probe_at}" ] && [ $((RM_NOW - rm_probe_at)) -lt "${RM_PROBE_SECONDS}" ]; then
    return 0
  fi
  if rm_busy; then
    if [ "${rm_waiting}" = 0 ]; then
      printf 'RMNOTE\tbusy: plant check deferred\n'
      rm_waiting=1
    fi
    if [ -z "${rm_probe_at}" ] || [ $((RM_NOW - rm_probe_at)) -ge "${RM_BUSY_MAX}" ]; then rm_start; fi
    return 0
  fi
  if [ "${rm_waiting}" = 1 ]; then
    printf 'RMNOTE\tplant check resumed\n'
    rm_waiting=0
  fi
  rm_start
}

rm_end() { # a check under way ends with the heartbeat
  if [ -n "${rm_job}" ] && ! rm_ended; then rm_stop_tree "${rm_job}"; fi
}

RM_LOW=""
RM_CPUS=1
if [ "${RM_ROOT}" = 1 ]; then
  if nice -n 19 true 2>/dev/null; then RM_LOW="nice -n 19"; fi
  if ionice -t -c 3 true 2>/dev/null; then RM_LOW="${RM_LOW} ionice -t -c 3"; fi
  rm_cpus
fi
trap rm_end EXIT
trap 'exit 0' HUP INT TERM # a session ending (SSM hangs up) still runs rm_end

rm_now
RM_START="${RM_NOW}"
rm_last="(none yet)" # the first check is always sent, even an empty one
while :; do
  rm_now
  rm_why=""
  if [ -f "${RM_DIR}/error.txt" ]; then
    rm_state=failed
    IFS= read -r rm_why <"${RM_DIR}/error.txt" || :
  elif [ -f "${RM_DIR}/ready" ]; then
    rm_state=ready
  else
    rm_state=setup
  fi
  printf 'RMHB\t%s\t%s\t%s\n' "${RM_NOW}" "${rm_state}" "${rm_why}" || exit 0
  if [ "${RM_ROOT}" = 1 ]; then
    rm_collect
    rm_due
  fi
  [ $((RM_NOW - RM_START)) -lt "${RM_MAX}" ] || exit 0
  rm_nap
done
