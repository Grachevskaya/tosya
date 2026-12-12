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

mapfile -d '' -t tracked < <(git ls-files -z)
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


def issues(name, data):
    if name.endswith(('.sh', '.yml', '.yaml', '.prop', '.md', '.txt', '.cmake')) and b'\t' in data:
        yield 'contains a tab'
    if name.endswith('.md'):
        if not data.startswith(b'# '):
            yield 'first line is not a markdown heading'
        if re.search(rb'^#+[^ #\r\n]', data, re.MULTILINE):
            yield 'a heading has no space after its hashes'
    if re.search(rb'[ \t]\r?$', data, re.MULTILINE):
        yield 'trailing whitespace'
    if b'\r' in data:
        yield 'CRLF line ending'
    if data and not data.endswith(b'\n'):
        yield 'no newline at end of file'


failed = False
for name in sys.argv[1:]:
    for issue in issues(name, Path(name).read_bytes()):
        print(f'  {name}: {issue}')
        failed = True
sys.exit(failed)
PY

# ---- shell ---------------------------------------------------------------
echo "shell: ${#sh[@]} files"
for f in "${sh[@]}"; do bash -n "$f" || note "$f: syntax"; done

echo
if [ "$fail" = 0 ]; then
  echo 'format: OK'
else
  echo 'format: FAILED'
fi
exit "$fail"
