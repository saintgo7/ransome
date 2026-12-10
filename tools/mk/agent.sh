#!/bin/bash
# agent.sh <출력.exe> [--core stub|detect] [--ui stub|real] [--main real|mock] [--with sense,lan,svc,winsrc,bundle,check]
# 표준 런타임 없이 XP SP3·i586 용 실행 파일을 만든다.
set -eu
cd "$(dirname "$0")/../.."
OUT=$1; shift; CORE=detect; UI=real; WITH=""; MAIN=agent/main
while [ $# -gt 0 ]; do case $1 in --core) CORE=$2;; --ui) UI=$2;; --with) WITH=$2;; --main) [ "$2" = mock ] && MAIN=agent/glue/mockhost;; *) echo "모르는 인자: $1"; exit 2;; esac; shift 2; done
CC=i686-w64-mingw32-gcc; B=$(mktemp -d); trap 'rm -rf "$B"' EXIT
CF="-std=c99 -Wall -Wextra -Werror -Os -march=i586 -mtune=i686 -mno-mmx -mno-sse -ffreestanding -fno-asynchronous-unwind-tables -fno-ident -ffunction-sections -fdata-sections -fno-stack-protector -finput-charset=UTF-8 -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0501 -DWINVER=0x0501 -DNDEBUG"
INC="-Iagent/include -Iagent/glue/gen -Icore/event -Icore/base -Icore/$CORE -Ithird_party/qrcodegen"
SRC="agent/glue/crt0.c agent/glue/modules.c agent/glue/rg_twin.c agent/glue/gen/rg_strings.c agent/glue/gen/rg_model.c core/event/rg_event.c $(ls core/base/rg_*.c) $(ls core/$CORE/rg_*.c) $(find $MAIN -maxdepth 1 -name '*.c')"
if [ "$UI" = real ]; then SRC="$SRC $(find agent/ui -maxdepth 1 -name '*.c') third_party/qrcodegen/qrcodegen.c"; else SRC="$SRC agent/glue/stub_ui/stub_ui.c"; fi
for w in ${WITH//,/ }; do CF="$CF -DRG_WITH_$(echo "$w" | tr a-z A-Z)"; INC="$INC -Iagent/$w"; SRC="$SRC $(find "agent/$w" -maxdepth 1 -name '*.c')"
done
case ",$WITH," in *,lan,*|*,svc,*) INC="$INC -Icore/net"; SRC="$SRC $(ls core/net/rg_*.c)";; esac
i=0; OBJ=""
for s in $SRC; do i=$((i+1)); o=$B/$i.o; X=""; case $s in */crt0.c) X="-fno-builtin -fno-tree-loop-distribute-patterns";; third_party/*) X="-w";; esac; $CC $CF $X $INC -c "$s" -o "$o" & OBJ="$OBJ $o"; [ $((i%8)) -eq 0 ] && wait; done; wait
for o in $OBJ; do [ -f "$o" ] || { echo "컴파일 실패"; exit 1; }; done
i686-w64-mingw32-windres -I agent/glue agent/glue/rgagent.rc "$B/res.o"; OBJ="$OBJ $B/res.o"
$CC -nostartfiles -nodefaultlibs -Wl,--gc-sections -Wl,-e,_rg_entry@0 -Wl,--subsystem,windows:5.1 -Wl,--major-os-version,5 -Wl,--minor-os-version,1 -Wl,--no-insert-timestamp -Wl,--stack,1048576 -s $OBJ -o "$OUT" \
  -lkernel32 -luser32 -lgdi32 -ladvapi32 -lshell32 -lws2_32 -liphlpapi -lpsapi -lpowrprof -lcomctl32 -lwtsapi32 -luserenv -lgcc
echo "built $OUT $(stat -c %s "$OUT") bytes"
