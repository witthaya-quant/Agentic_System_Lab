#!/usr/bin/env sh
set -eu
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"
TMP_RT="$(mktemp -d "${TMPDIR:-/tmp}/verify-rt.XXXXXX")"
trap 'rm -rf "$TMP_RT"' EXIT
python3 -I -B -c "import pathlib; assert pathlib.Path('FEATURE_MAP.md').is_file()"
python3 -I -B -m unittest discover -s tests -p "test_*.py"
echo "RUNTIME_VERIFICATION_OK scratch=$TMP_RT"
