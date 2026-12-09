#!/bin/bash
# lsp-check.sh <dir>... : language-server diagnostics must be zero for every source file.
bad=0
for d in "$@"; do
  while IFS= read -r -d '' f; do
    out=$(timeout 90 clangd --check="$f" 2>&1); n=$(printf '%s\n' "$out" | grep -c -E '^E\[.*\[[a-z_-]+\] Line|^E\[.*(error|warning):')
    printf '%s\n' "$out" | grep -q 'All checks completed, 0 errors' || n=$((n+1))
    [ "$n" -gt 0 ] && { echo "clangd: $f"; printf '%s\n' "$out" | grep -E '^E\[' | head -8; bad=1; }
  done < <(find "$d" -type f \( -name '*.c' -o -name '*.h' \) -print0)
  if [ -n "$(find "$d" -name '*.py' -print -quit)" ]; then pyright "$d" | tail -40 | tee /dev/stderr | grep -q '^0 errors' 2>/dev/null || bad=1; fi 2>&1
done
[ $bad -eq 0 ] && echo "LSP: 0 diagnostics"; exit $bad
