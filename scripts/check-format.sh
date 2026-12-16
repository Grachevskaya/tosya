#!/usr/bin/env bash
# Check tracked sources, scripts and documentation without scanning build output.
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
note() {
  echo "  $1"
  fail=1
}

system_path=$(command -p getconf PATH)
export PATH="$system_path:$PATH"

mapfile -d '' -t tracked < <(git -c safe.directory="$PWD" ls-files -z)
wait "$!" # mapfile alone does not report a failed git invocation.
cxx=() text=() sh=()
for f in "${tracked[@]}"; do
  [[ -f $f ]] || continue # Skip gitlinks and files removed from the working tree.
  case "$f" in
  *.png | *.jpg | *.gif | *.zip | *.ko | *.apk | *.jar | *.so) continue ;;
  *.c | *.cc | *.cpp | *.h | *.hpp) cxx+=("./$f") ;;
  *.sh) sh+=("./$f") ;;
  esac
  text+=("$f")
done

echo "clang-format: ${#cxx[@]} files"
if ((${#cxx[@]})); then
  "${CLANG_FORMAT:-clang-format}" --dry-run -Werror "${cxx[@]}" || note 'clang-format failed'
fi

# ---- whitespace and line endings -----------------------------------------
echo "whitespace: ${#text[@]} files"
# Read each file once, in binary mode so newline translation cannot hide CRLF.
python3 - "${text[@]}" <<'PY' || fail=1
import re
import sys
from pathlib import Path


SPACE_INDENTED = ('.sh', '.yml', '.yaml', '.prop', '.md', '.txt', '.cmake')


def checks(name):
    # Report only the first hit per rule, even for a file converted entirely to CRLF.
    if name.endswith(SPACE_INDENTED):
        yield rb'\t', 'contains a tab'
    if name.endswith('.md'):
        yield rb'\A(?!# )', 'first line is not a markdown heading'
        yield rb'^#+[^ #\r\n]', 'a heading has no space after its hashes'
    yield rb'[ \t]\r?$', 'trailing whitespace'
    yield rb'\r', 'carriage return (expected LF)'
    yield rb'[^\n]\Z', 'no newline at end of file'


failed = False
for name in sys.argv[1:]:
    data = Path(name).read_bytes()
    for pattern, issue in checks(name):
        match = re.search(pattern, data, re.MULTILINE)
        if match:
            line = data.count(b'\n', 0, match.start()) + 1
            print(f'{name}:{line}: {issue}')
            failed = True
sys.exit(failed)
PY

# ---- shell ---------------------------------------------------------------
echo "shell: ${#sh[@]} files"
for f in "${sh[@]}"; do bash -n "$f" || note "$f: syntax"; done

echo
if ((fail == 0)); then
  echo 'format: OK'
else
  echo 'format: FAILED'
fi
exit "$fail"
