#!/usr/bin/env bash
# Pre-commit secret gate for a Git repository.
# It runs the CDP "secrets-staged" profile against staged changes only.
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"

if [[ -n "${CDP_ROOT:-}" ]]; then
  cdp_root="$CDP_ROOT"
elif [[ -f "$repo_root/dist/cli/index.js" || -f "$repo_root/src/cli/index.ts" ]]; then
  cdp_root="$repo_root"
else
  echo "pre-commit: cannot find the Cyber Defense Platform. Set CDP_ROOT." >&2
  exit 1
fi

if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "pre-commit: DATABASE_URL is not set. Load the platform environment first." >&2
  exit 1
fi

if [[ -f "$cdp_root/dist/cli/index.js" ]]; then
  cli=(node "$cdp_root/dist/cli/index.js")
elif [[ -x "$cdp_root/node_modules/.bin/tsx" && -f "$cdp_root/src/cli/index.ts" ]]; then
  cli=("$cdp_root/node_modules/.bin/tsx" "$cdp_root/src/cli/index.ts")
else
  echo "pre-commit: build the platform (npm run build) or install its dependencies first." >&2
  exit 1
fi

# Allow the repository being committed. Keep a caller-provided wider allowlist.
if [[ -z "${SCAN_ALLOWED_ROOTS:-}" ]]; then
  export SCAN_ALLOWED_ROOTS="$repo_root"
fi

"${cli[@]}" scan \
  --profile "${CDP_PRECOMMIT_PROFILE:-secrets-staged}" \
  --target "$repo_root" \
  --wait \
  --fail-on "${CDP_PRECOMMIT_FAIL_ON:-high}" \
  --source precommit

if [[ "${CDP_PRECOMMIT_SAST:-0}" == "1" ]]; then
  "${cli[@]}" scan \
    --profile sast \
    --target "$repo_root" \
    --wait \
    --fail-on "${CDP_PRECOMMIT_FAIL_ON:-high}" \
    --source precommit
fi
