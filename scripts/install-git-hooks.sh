#!/usr/bin/env bash
# Install the CDP pre-commit hook into the current Git repository.
# An existing hook is never overwritten unless the caller passes --force.
set -euo pipefail

force=0
if [[ "${1:-}" == "--force" ]]; then
  force=1
fi

platform_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
chmod +x "$platform_root/scripts/pre-commit.sh"
target_root="$(git rev-parse --show-toplevel)"
cd "$target_root"
hooks_dir="$(git rev-parse --git-path hooks)"
destination="$hooks_dir/pre-commit"

mkdir -p "$hooks_dir"

if [[ -e "$destination" ]]; then
  if grep -q "CDP pre-commit wrapper" "$destination" 2>/dev/null; then
    echo "Updating existing CDP pre-commit hook at $destination"
  elif [[ "$force" -ne 1 ]]; then
    echo "A pre-commit hook already exists at $destination." >&2
    echo "It was not changed. Merge your checks into scripts/pre-commit.sh, then rerun with --force." >&2
    exit 1
  else
    backup="$destination.pre-cdp.$(date +%Y%m%d%H%M%S)"
    cp "$destination" "$backup"
    echo "Existing hook backed up to $backup"
  fi
fi

escaped_platform_root="${platform_root//\'/\'\\\'\'}"
cat > "$destination" <<EOF
#!/usr/bin/env bash
# CDP pre-commit wrapper. Reinstall with scripts/install-git-hooks.sh after moving the platform.
set -euo pipefail
_cdp_default_root='${escaped_platform_root}'
export CDP_ROOT="\${CDP_ROOT:-\$_cdp_default_root}"
exec "\$_cdp_default_root/scripts/pre-commit.sh" "\$@"
EOF
chmod 0755 "$destination"
echo "Installed CDP pre-commit hook at $destination"
echo "The hook needs DATABASE_URL and a running or local platform database."
