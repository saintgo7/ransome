#!/bin/bash
# build.sh <출력.exe> [본체.c] : 화면 시연 프로그램. 본체를 주면 rg_ui.c 대신 그것을 넣는다(시험용). 컴파일 인자는 tools/mk/agent.sh 의 것을 그대로 읽어 쓴다.
set -eu
OUT=$(realpath -m "${1:?출력 경로}"); MAINC=${2:-agent/ui/demo/main.c}; cd "$(dirname "$0")/../../.."
B=$(mktemp -d); trap 'rm -rf "$B"' EXIT
CC=i686-w64-mingw32-gcc; CORE=stub
eval "$(grep -E '^(CF|INC)=' tools/mk/agent.sh)"
OBJ=""
$CC $CF $INC -c agent/ui/rg_ui_pcname.c -o "$B/pcname.o" # 시연에는 안 들어가지만 깨지지 않았는지 본다
for s in agent/glue/crt0.c agent/glue/gen/rg_strings.c $(find agent/ui -maxdepth 1 -name '*.c' ! -name rg_ui_pcname.c $([ $# -gt 1 ] && echo '! -name rg_ui.c')) $MAINC third_party/qrcodegen/qrcodegen.c; do
  o=$B/$(basename "$s" .c).o; X=""
  case $s in */crt0.c) X="-fno-builtin -fno-tree-loop-distribute-patterns";; third_party/*) X="-w";; esac
  $CC $CF $X $INC -c "$s" -o "$o"; OBJ="$OBJ $o"
done
$CC -nostartfiles -nodefaultlibs -Wl,--gc-sections -Wl,-e,_rg_entry@0 -Wl,--subsystem,windows:5.1 -Wl,--major-os-version,5 -Wl,--minor-os-version,1 \
  -Wl,--no-insert-timestamp -Wl,--stack,1048576 -s $OBJ -o "$OUT" -lkernel32 -luser32 -lgdi32 -ladvapi32 -lshell32 -lpowrprof -lgcc
echo "built $OUT $(stat -c %s "$OUT") bytes"
