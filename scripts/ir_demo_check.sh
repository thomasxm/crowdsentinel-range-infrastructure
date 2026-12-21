#!/usr/bin/env bash
# ir_demo_check.sh — the CS IR demo, asked by a separate Claude (docs/demo-ir-live-range.md).
#
# Asks each prompt in scenarios/ir-demo/prompts.json through a headless `claude -p` that can use
# ONLY the CrowdSentinel MCP server the range runs (scripts/range-mcp.sh, http://127.0.0.1:8000/mcp/):
# no shell, no file reads, no web. Then checks each answer, as its prompt asks: the framework picture
# (Cyber Kill Chain stages, Pyramid of Pain, Diamond Model, IoCs linked to a technique or stage), the
# ATT&CK techniques the attacks ran (.runs/attack-*.json; at least IR_DEMO_TECHNIQUE_MIN percent, default
# 80, a sub-technique counting when it or its parent is named) and the hidden C2 addresses
# (.runs/plant-obfuscated.json).
# The answers vary run to run; the check does not.
#
#   ./scripts/ir_demo_check.sh            # all three prompts
#   ./scripts/ir_demo_check.sh 2-powershell   # one prompt by id
#
# Output: .runs/ir-demo/<id>.jsonl (the full session: every MCP call and result), <id>.answer.md,
# and a PASS/FAIL line per prompt with the numbers. Exit 1 if any prompt falls short.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO="${REPO}/scenarios/ir-demo"
TRUTH="${REPO}/.runs/plant-obfuscated.json"
OUT="${REPO}/.runs/ir-demo"
ONLY="${1:-}"
TECHNIQUE_MIN="${IR_DEMO_TECHNIQUE_MIN:-80}"
log() { printf '[ir-demo] %s\n' "$*" >&2; }

command -v claude >/dev/null || { log "FATAL: the claude CLI is not installed (https://claude.ai/install.sh)"; exit 1; }
command -v jq >/dev/null || { log "FATAL: jq is not installed"; exit 1; }
[ -f "${TRUTH}" ] || { log "FATAL: ${TRUTH} is missing: run 'make ir-demo-data' first"; exit 1; }
TECHNIQUES="$(cat "${REPO}"/.runs/attack-linux.json "${REPO}"/.runs/attack-windows.json 2>/dev/null \
  | jq -r '.techniques[]?' | sort -u)"
curl -s -o /dev/null --max-time 5 "http://127.0.0.1:8000/mcp/" \
  || { log "FATAL: no MCP server on 127.0.0.1:8000: start ./scripts/range-mcp.sh in another terminal"; exit 1; }
mkdir -p "${OUT}"

# The framework picture CrowdSentinel's workflow gives: Cyber Kill Chain stages, the Pyramid of Pain, the
# Diamond Model, and IoCs tied to a technique or stage on the same line (a table row or bullet), not a
# bare list. Required where a prompt sets "frameworks": at least 4 stages, both models, 5 linked lines.
STAGES=("reconnaissance" "weaponi[sz]ation" "delivery" "exploitation" "installation"
        "command[ _-]*(and|&)[ _-]*control" "actions?[ _-]*on[ _-]*objectives")
IOC_RE='([0-9]{1,3}\.){3}[0-9]{1,3}|https?://|[A-Za-z]:\\|/(etc|tmp|var|root|usr|home|opt)/|HK(LM|CU|U)\\|[0-9a-fA-F]{32,}'
LINK_RE='T1[0-9]{3}|reconnaissance|weaponi|delivery|exploitation|installation|command.and.control|actions on objectives'
frameworks() {  # $1 = answer file: prints the numbers, returns 1 when the picture falls short
  local f="$1" s stages=0 pyramid diamond linked
  for s in "${STAGES[@]}"; do grep -qiE "${s}" "${f}" && stages=$((stages + 1)); done
  pyramid="$(grep -ciE 'pyramid of pain' "${f}")"
  diamond="$(grep -ciE 'diamond' "${f}")"
  linked="$(grep -iE "${IOC_RE}" "${f}" | grep -ciE "${LINK_RE}")"
  printf '%s kill-chain stages, Pyramid of Pain %s, Diamond Model %s, %s IoC lines linked to a technique or stage' \
    "${stages}" "$([ "${pyramid}" -gt 0 ] && echo yes || echo no)" "$([ "${diamond}" -gt 0 ] && echo yes || echo no)" "${linked}"
  [ "${stages}" -ge 4 ] && [ "${pyramid}" -gt 0 ] && [ "${diamond}" -gt 0 ] && [ "${linked}" -ge 5 ]
}

failed=0
while IFS=$'\t' read -r id want_frameworks want_techniques expect prompt; do
  [ -n "${ONLY}" ] && [ "${ONLY}" != "${id}" ] && continue
  log "prompt ${id}: ${prompt}"
  # Only the CrowdSentinel MCP tools (and skills): the answer must come from the range's data (no file
  # reads either: the ground truth sits in .runs/).
  # From an empty folder: started in this repo, Claude Code would hand it the repo's CLAUDE.md and the
  # branch and commit messages, which describe the plants (it said so in a live run, 2026-12-05).
  work="$(mktemp -d)"
  (cd "${work}" && claude -p "${prompt}" \
    --mcp-config "${DEMO}/mcp.json" --strict-mcp-config \
    --allowedTools mcp__crowdsentinel Skill \
    --disallowedTools Bash Edit Write NotebookEdit Read Glob Grep WebFetch WebSearch Agent \
    --output-format stream-json --verbose < /dev/null > "${OUT}/${id}.jsonl" 2> "${OUT}/${id}.stderr") || true
  rmdir "${work}" 2>/dev/null || true
  # (< /dev/null: claude reads its input, which here is the rest of the prompt list)
  answer="${OUT}/${id}.answer.md"
  jq -r 'select(.type=="result") | .result // empty' "${OUT}/${id}.jsonl" > "${answer}"
  calls="$(jq -r 'select(.type=="assistant") | .message.content[]? | select(.type=="tool_use") | .name' "${OUT}/${id}.jsonl" \
           | sed 's/^mcp__crowdsentinel__//' | sort | uniq -c | sort -rn | awk '{printf "%s%s x%s", (NR>1?", ":""), $2, $1}')"
  log "  MCP calls: ${calls:-none}"
  if [ ! -s "${answer}" ]; then log "  FAIL ${id}: no answer (see ${OUT}/${id}.stderr)"; failed=1; continue; fi
  ok=1 parts=()
  if [ "${want_frameworks}" = "true" ]; then
    fw="$(frameworks "${answer}")" || ok=0
    parts+=("${fw}")
  fi
  if [ "${want_techniques}" = "true" ] && [ -n "${TECHNIQUES}" ]; then
    named=0 total=0 unnamed=()
    while IFS= read -r t; do
      total=$((total + 1))
      if grep -qE "${t%%.*}(\.[0-9]{3})?([^0-9]|$)" "${answer}"; then named=$((named + 1)); else unnamed+=("${t}"); fi
    done <<< "${TECHNIQUES}"
    parts+=("${named} of ${total} planted ATT&CK techniques named${unnamed[*]:+ (not: ${unnamed[*]})}")
    [ $((named * 100)) -ge $((total * TECHNIQUE_MIN)) ] || ok=0
  fi
  if [ "${expect}" != "none" ]; then
    missing=()
    while IFS= read -r c2; do
      grep -qiF "${c2}" "${answer}" || missing+=("${c2}")
    done < <(jq -r --arg e "${expect}" '.plants[] | select($e == "all" or .host == $e) | .c2_host' "${TRUTH}")
    want="$(jq -r --arg e "${expect}" '[.plants[] | select($e == "all" or .host == $e)] | length' "${TRUTH}")"
    parts+=("$((want - ${#missing[@]})) of ${want} hidden C2 addresses named${missing[*]:+ (missing ${missing[*]})}")
    [ "${#missing[@]}" -eq 0 ] || ok=0
  fi
  summary="$(printf '%s; ' "${parts[@]}")"
  summary="${summary%; }"
  if [ "${ok}" = 1 ]; then log "  PASS ${id}: ${summary} (answer: ${answer})"; else log "  FAIL ${id}: ${summary} (answer: ${answer})"; failed=1; fi
done < <(jq -r '.prompts[] | [.id, (.frameworks | tostring), (.techniques | tostring), .c2, .prompt] | @tsv' "${DEMO}/prompts.json")
exit "${failed}"
