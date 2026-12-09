#!/bin/bash
# lsp-check.sh <폴더>... : 언어 서버 진단이 하나도 없어야 통과한다.
bad=0
for d in "$@"; do
  while IFS= read -r -d '' f; do
    out=$(timeout 90 clangd --check="$f" --check-locations=0 2>&1)
    hits=$(printf '%s\n' "$out" | grep -E '^[EW]\[[0-9:.]+\] (\[[a-zA-Z0-9_-]+\] Line|.*Failed to )')
    if [ -n "$hits" ] || ! printf '%s\n' "$out" | grep -q 'All checks completed'; then echo "clangd: $f"; printf '%s\n' "${hits:-$(printf '%s\n' "$out" | tail -3)}" | head -8; bad=1; fi
  done < <(find "$d" -type f \( -name '*.c' -o -name '*.h' \) -print0)
  if [ -n "$(find "$d" -name '*.py' -print -quit)" ]; then out=$(pyright "$d" 2>&1) || { printf '%s\n' "$out" | tail -40; bad=1; }; fi
done
[ $bad -eq 0 ] && echo "LSP: 0 diagnostics"
exit $bad
