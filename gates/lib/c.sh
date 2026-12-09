#!/bin/bash
# c.sh : shared checks for portable C modules. usage: rg_cgate <out-prefix> "<sources>" "<test source>" [include dirs...]
set -u
CW="-std=c99 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror"
B=${RG_BUILD:-${TMPDIR:-/tmp}/rgbuild}; mkdir -p "$B"
rg_cgate(){ local n=$1 s=$2 t=$3; shift 3; local I=""; for i in "$@"; do I="$I -I$i"; done
  gcc $CW -O2 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined $I $s $t -o "$B/$n" -lm || return 1
  timeout 600 "$B/$n" || { echo "native test failed: $n"; return 1; }
  i686-w64-mingw32-gcc -std=c99 -Wall -Wextra -Werror -O2 -march=i586 $I $s $t -o "$B/$n.exe" -lm || return 1
  timeout 900 wine "$B/$n.exe" || { echo "32-bit Windows test failed: $n"; return 1; }; }
rg_cforbid(){ # core sources: no floating point, no heap, no OS headers
  python3 - "$@" <<'PY'
import re,sys
bad=0
for f in sys.argv[1:]:
    s=open(f,encoding='utf-8',errors='replace').read()
    s=re.sub(r'/\*.*?\*/|//[^\n]*',lambda m:'\n'*m.group(0).count('\n'),s,flags=re.S)
    s=re.sub(r'"(?:\\.|[^"\\\n])*"','""',s)
    for i,l in enumerate(s.split('\n'),1):
        if re.search(r'\b(float|double|malloc|calloc|realloc|free|alloca)\b|<(windows|winsock2?|math|time|stdio)\.h>',l): print(f'{f}:{i}: forbidden in core: {l.strip()[:90]}'); bad=1
sys.exit(bad)
PY
}
