# shellcheck shell=bash
# Where the CrowdSentinel MCP server checkout is, for range-mcp.sh and `make mcp`. Sourced, not run.

# The folder names it is usually cloned as: the GitHub repository's, then the package's.
CS_REPO_NAMES=(CrowdSentinels-AI-MCP crowdsentinel-mcp-server)

# CS_REPO (or the older CS_MCP_DIR) when set, else the first sibling of $1 (this repository) under
# one of CS_REPO_NAMES with an executable switch-transport.sh. Prints the path; non-zero when none.
find_cs_repo() {
  local range_repo="$1" name
  if [ -n "${CS_REPO:-${CS_MCP_DIR:-}}" ]; then
    printf '%s' "${CS_REPO:-${CS_MCP_DIR}}"
    return 0
  fi
  for name in "${CS_REPO_NAMES[@]}"; do
    if [ -x "${range_repo}/../${name}/switch-transport.sh" ]; then
      printf '%s' "$(cd "${range_repo}/../${name}" && pwd)"
      return 0
    fi
  done
  return 1
}
