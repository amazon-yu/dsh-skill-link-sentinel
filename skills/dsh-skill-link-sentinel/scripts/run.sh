#!/usr/bin/env sh
# Run dsh-skill-link-sentinel's scanner with a working Python 3.10+.
#
# Resolves Python in this order: $SKILL_LINK_SENTINEL_PYTHON, python3, python.
# Delegates to scripts/run.py without changing the caller's working directory
# so relative paths (`.`, `./target`, `--json out.json`) resolve from caller cwd.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

resolve_python() {
  if [ -n "${SKILL_LINK_SENTINEL_PYTHON:-}" ]; then
    if [ -x "$SKILL_LINK_SENTINEL_PYTHON" ]; then
      printf '%s\n' "$SKILL_LINK_SENTINEL_PYTHON"
      return 0
    fi
    printf 'SKILL_LINK_SENTINEL_PYTHON points at %s, which is not executable.\n' \
      "$SKILL_LINK_SENTINEL_PYTHON" >&2
    return 1
  fi

  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      version=$("$candidate" -c 'import sys; print(sys.version_info[0]*100+sys.version_info[1])' 2>/dev/null || true)
      case "$version" in
        ''|*[!0-9]*) continue ;;
      esac
      if [ "$version" -ge 310 ]; then
        printf '%s\n' "$candidate"
        return 0
      fi
    fi
  done

  printf 'No Python 3.10+ found. Install Python or set SKILL_LINK_SENTINEL_PYTHON.\n' >&2
  return 1
}

python_bin=$(resolve_python)
exec "$python_bin" "$script_dir/run.py" "$@"
