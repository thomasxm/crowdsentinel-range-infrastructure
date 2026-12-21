# shellcheck shell=bash
# The EVTX attack samples, shared by range.sh (make up, attack-windows, ingest-evtx) and
# coverage_evtx.sh (make coverage-evtx). Sourced, not run. Needs git, and no AWS.
#
# EVTX_DIR             where the samples are, or where resolve_evtx_dir fetches them
#                      (default .cache/evtx-attack-samples in this checkout, gitignored)
# EVTX_SAMPLES_URL     the public sbousseaden set
# EVTX_SAMPLES_COMMIT  the pinned commit

EVTX_DIR="${EVTX_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.cache/evtx-attack-samples}"
EVTX_SAMPLES_URL="${EVTX_SAMPLES_URL:-https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES}"
EVTX_SAMPLES_COMMIT="${EVTX_SAMPLES_COMMIT:-4ceed2f4706daf601c212a8f91c113dd85349a2c}"

evtx_log() { printf '[range] %s\n' "$*" >&2; }

# The EVTX attack-sample directory: $1, else EVTX_DIR. A folder that exists is used as is (with a
# warning when it is a git checkout of another commit than the pin). A missing one is filled with
# the public samples at the pinned commit, fetched into a sibling and renamed into place only when
# complete, so an interrupted fetch never leaves a half-filled folder that a later run would take for
# the samples; Ctrl-C or a kill removes the sibling. When another run fills the folder first, its
# copy is kept and this one discarded (mv -T never moves a copy inside it). Prints the path;
# non-zero only when the fetch fails.
resolve_evtx_dir() {
  local dir="${1:-${EVTX_DIR}}" part head
  dir="${dir%/}"
  dir="${dir:-/}"
  if [ -d "${dir}" ]; then
    if [ -e "${dir}/.git" ]; then
      head="$(git -C "${dir}" rev-parse -q --verify HEAD 2>/dev/null)" || head=""
      if [ -n "${head}" ] && [ "${head#"${EVTX_SAMPLES_COMMIT}"}" = "${head}" ]; then
        evtx_log "evtx-ingest: warning: ${dir} is at ${head:0:12}, not the pinned ${EVTX_SAMPLES_COMMIT:0:12}; remove it to fetch the pinned samples"
      fi
    fi
    printf '%s' "${dir}"
    return 0
  fi
  evtx_log "evtx-ingest: no samples at ${dir}; fetching ${EVTX_SAMPLES_URL} at ${EVTX_SAMPLES_COMMIT:0:12}"
  mkdir -p "$(dirname "${dir}")" && part="$(mktemp -d "${dir}.partial.XXXXXX")" || return 1
  trap 'rm -rf "${part}"; exit 130' INT TERM HUP
  if git -C "${part}" init -q \
    && GIT_TERMINAL_PROMPT=0 git -C "${part}" fetch -q --depth 1 "${EVTX_SAMPLES_URL}" "${EVTX_SAMPLES_COMMIT}" >&2 \
    && git -C "${part}" -c advice.detachedHead=false checkout -q FETCH_HEAD >&2 \
    && { mv -T "${part}" "${dir}" 2>/dev/null || [ -d "${dir}" ]; }; then
    trap - INT TERM HUP
    rm -rf "${part}"   # nothing left when the rename succeeded; another run's copy won otherwise
    printf '%s' "${dir}"
    return 0
  fi
  trap - INT TERM HUP
  evtx_log "evtx-ingest: fetching the samples failed; set EVTX_DIR to an existing copy of ${EVTX_SAMPLES_URL}"
  rm -rf "${part}"
  return 1
}
