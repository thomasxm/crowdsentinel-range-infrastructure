#!/usr/bin/env bash
# Fetch a PINNED SigmaHQ ruleset release into .sigma/ (gitignored) for the
# detection-coverage loop (Phase A, Initiative 1). Idempotent: re-running with the
# same ref is a no-op. Pinning a release tag keeps coverage runs reproducible the
# same way the ART kill-chain pins an atomic-red-team commit SHA.
#
# Usage:
#   scripts/fetch_sigma_rules.sh                 # default ref + 'core' tier
#   SIGMA_REF=r2026-04-01 SIGMA_TIER=all scripts/fetch_sigma_rules.sh
set -euo pipefail

SIGMA_REF="${SIGMA_REF:-r2026-04-01}"          # pinned SigmaHQ release tag
SIGMA_TIER="${SIGMA_TIER:-core}"               # core | core+ | core++ | all
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$ROOT/.sigma/$SIGMA_REF-$SIGMA_TIER"
STAMP="$DEST/.fetched"

case "$SIGMA_TIER" in
  core)   ASSET="sigma_core.zip" ;;
  core+)  ASSET="sigma_core+.zip" ;;
  core++) ASSET="sigma_core++.zip" ;;
  all)    ASSET="sigma_all_rules.zip" ;;
  *) echo "unknown SIGMA_TIER='$SIGMA_TIER' (core|core+|core++|all)" >&2; exit 2 ;;
esac

if [ -f "$STAMP" ]; then
  # Info -> stderr; ONLY the resolved path goes to stdout (callers capture $(...)).
  echo "sigma rules already present: $DEST ($(find "$DEST" -name '*.yml' | wc -l) rules)" >&2
  echo "$DEST"
  exit 0
fi

URL="https://github.com/SigmaHQ/sigma/releases/download/$SIGMA_REF/$ASSET"
echo "fetching $URL ..." >&2
mkdir -p "$DEST"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
if ! curl -fsSL "$URL" -o "$tmp/sigma.zip"; then
  echo "FAILED to download $URL — check SIGMA_REF/SIGMA_TIER" >&2
  exit 1
fi
unzip -q -o "$tmp/sigma.zip" -d "$DEST"
count="$(find "$DEST" -name '*.yml' | wc -l)"
if [ "$count" -lt 1 ]; then
  echo "FAILED: no .yml rules extracted to $DEST" >&2
  exit 1
fi
touch "$STAMP"
echo "fetched $count sigma rules -> $DEST" >&2
echo "$DEST"
