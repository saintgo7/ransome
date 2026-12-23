#!/bin/bash
cd "$(dirname "$0")/.." || exit 1
B=${RG_BUILD:-${TMPDIR:-/tmp}/rgbuild}; mkdir -p "$B"
gcc -std=c99 -Wall -Wextra -Wpedantic -Wconversion -Werror -fsanitize=undefined -Iagent/include gates/lib/tick_due.c -o "$B/tick_due" && "$B/tick_due" || exit 1
# 틱 기한은 rg_tick.h 로만 견준다. 부호 있는 차이로 견주는 줄이 하나라도 있으면 실패(알려진 예외 eq_flush 는 괄호가 겹쳐 잡히지 않는다)
hits=$(git grep -nE '\((int32_t|int|long|LONG)\) *\([^()]*(now|tick|_ms|_at|next_|GetTickCount)[^()]* - ' -- agent/ core/net)
[ -z "$hits" ] || { echo "부호 있는 틱 비교:"; echo "$hits"; exit 1; }
bash tools/mk/agent.sh "$B/rgagent.exe" --core stub --ui stub || exit 1
python3 tools/win-audit.py "$B/rgagent.exe" 131072 || exit 1
i686-w64-mingw32-gcc -std=c99 -municode -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0501 -Iagent/main -Iagent/include -Icore/base -Icore/event -Icore/detect -Icontracts \
  gates/lib/excl_test.c agent/main/util.c -lshell32 -lshlwapi -ladvapi32 -luser32 -o "$B/excl.exe" 2>"$B/excl.log" || { tail -20 "$B/excl.log"; exit 1; }
timeout 60 wine "$B/excl.exe" || { echo "제외 폴더 판단이 틀림"; exit 1; }
[ "$(timeout 60 wine "$B/rgagent.exe" --selftest --log-stdout | tr -d '\r' | tail -1)" = "RG SELFTEST ok" ] || { echo "--selftest 실패"; exit 1; }
timeout 60 wine "$B/rgagent.exe" --no-such-flag; [ $? -eq 2 ] || { echo "모르는 인자의 종료 값이 2 가 아님"; exit 1; }
timeout 60 wine "$B/rgagent.exe" --portable 'Z:\no\such\folder' --log-stdout > "$B/nr.txt"; [ $? -eq 3 ] && grep -q "RG ERROR no-roots" "$B/nr.txt" || { echo "열 폴더가 없을 때의 종료 값 3 / RG ERROR no-roots 가 아님"; exit 1; }
timeout 300 python3 gates/lib/w1_03_smoke.py "$B/rgagent.exe" || exit 1
timeout 300 python3 gates/lib/w1_03_resident.py "$B/rgagent.exe" || exit 1
bash tools/lsp-check.sh agent/main agent/ticktest
