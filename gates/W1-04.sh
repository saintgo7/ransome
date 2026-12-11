#!/bin/bash
# 경고 화면: 빌드, 정적 감사, 자리 검사, 캡처의 QR 해독, 단추 동작, QR 글 시험, 언어 서버 진단
cd "$(dirname "$0")/.." || exit 1
B=${RG_BUILD:-${TMPDIR:-/tmp}/rgbuild}; mkdir -p "$B"
EXE=$(realpath "$B")/rgui_demo.exe; D=agent/ui/demo
fail(){ echo "W1-04 실패: $*"; exit 1; }
. gates/lib/c.sh
bash $D/build.sh "$EXE" || fail "빌드"
python3 tools/win-audit.py "$EXE" 262144 || fail "정적 감사"

XW=$(mktemp -d); . $D/xwine.sh; trap 'xw_stop; rm -rf "$XW"' EXIT
xw_start || fail "시험 화면 준비"
rg_cgate ui_qrtext agent/ui/rg_qrtext.c agent/ui/test/test_qrtext.c agent/ui || fail "QR 글 시험"
timeout 90 wine "$EXE" --check | tee "$XW/check"; grep -q "^RG CHECK ok" "$XW/check" || fail "잘림이나 겹침"

qr(){ # <크기> <기대 글 이름> <시연 인자...>
  local s=$1 n=$2; shift 2; xw_size "$s"; xw_run 2500 "$@" || fail "$n $s"
  xw_shot "$XW/s.png"; xw_wait || fail "$n $s: 시연 종료 값"
  zbarimg --raw -q "$XW/s.png" > "$XW/got"; { cat "$D/expect/$n.txt"; echo; } > "$XW/want" # zbarimg 이 끝에 줄바꿈 하나를 더한다
  cmp "$XW/got" "$XW/want" || { diff "$XW/got" "$XW/want"; fail "$n $s: QR 글이 다름"; }
  for g in "NorthWest 16242D" "SouthEast FFFFFF"; do
    [ "$(convert "$XW/s.png" -gravity "${g% *}" -crop 1x1+0+0 +repage -depth 8 rgb:- | xxd -p -u)" = "${g#* }" ] || fail "$n $s: 창이 화면을 다 덮지 않음"
  done
  echo "qr ok: $n $s"; }
for s in 800x600 1024x768 1920x1080; do
  qr $s normal-L2-ko --level 2; qr $s normal-L3-ko --level 3; qr $s longpc-L3-ko --level 3 --fixture longpc
done
qr 800x600 normal-L2-en --level 2 --lang en
for f in nocontact nopower unplug; do qr 800x600 $f-L3-ko --level 3 --fixture $f; done
qr 800x600 lock-L2-ko --level 2 --fixture lock

act(){ # <기대 기록> <누를 것> <시연 인자...>
  local want=$1 keys=$2; shift 2; xw_run 4000 "$@" || fail "$want"; sleep 1.2; eval "$keys"; xw_wait
  grep -qx "$want" "$XW/log" || { cat "$XW/log"; fail "기록에 '$want' 가 없음"; }; echo "act ok: $want"; }
xw_size 1024x768
bash $D/build.sh "$XW/drv.exe" gates/lib/ui_drv.c && timeout 90 wine "$XW/drv.exe" | tr -d "\r" | tee "$XW/drv"; grep -qx "UI DRIVER ok" "$XW/drv" || fail "사건이 바뀔 때의 화면"
nostop(){ # <까닭> <누를 것> <시연 인자...>: 멈추기가 눌리면 안 된다
  local why=$1 keys=$2; shift 2; xw_run 4000 "$@" || fail "$why"; sleep 1.2; eval "$keys"; xw_wait
  grep -q "RG STOP" "$XW/log" && fail "멈추기가 눌림: $why"; echo "nostop ok: $why"; }
# 아무도 없던 화면의 첫 입력은 깨우기만 한다. 시험 화면은 늘 그 상태로 시작한다
WAKE="xdotool mousemove 300 200; sleep .1; xdotool mousemove 320 210; sleep .7"
CLICK="xdotool mousedown 1; sleep .2; xdotool mouseup 1"
act "RG STOP dry hibernate" "$WAKE; xdotool key Tab; sleep .1; xdotool key Return" --level 3
act "RG STOP dry hibernate" "$WAKE; xdotool mousemove 400 320; $CLICK" --level 3
act "RG STOP dry poweroff" "$WAKE; xdotool mousemove 400 320; $CLICK; sleep .4; $CLICK" --level 2 --fixture poweroff
nostop "고르지 않고 Enter" "$WAKE; xdotool key Return" --level 3
nostop "아무도 없던 화면에서 첫 키" "xdotool key Return" --level 3
nostop "2단계에서 전원이 꺼지는 PC 는 한 번 더 묻는다" "$WAKE; xdotool mousemove 400 320; $CLICK" --level 2 --fixture poweroff
act "RG DEMO ack" "$WAKE; xdotool mousemove 800 646; $CLICK" --level 1
act "RG DEMO ack" "$WAKE; xdotool mousemove 800 545 click 1; sleep .3; xdotool key Tab; sleep .2; xdotool key Return" --level 1 # 제목 줄로 활성화한 뒤 키보드만
# 움직임이 멎어 단계가 0 이 되어도 경고는 사람이 닫을 때까지 남는다
xw_run 5000 --level 2 --fall 1500 || fail "fall"; sleep 3; xw_shot "$XW/s.png"; xw_wait
[ "$(zbarimg --raw -q "$XW/s.png")" = "$(cat $D/expect/normal-L2-ko.txt)" ] || fail "조용해지자 경고가 사라짐"
win(){ xdotool search --onlyvisible --name '랜섬 경보기' 2>/dev/null | wc -l; }
xw_run 8000 --level 2 --fall 1500 || fail "close"; sleep 2; eval "$WAKE"; n=$(win); xdotool key Escape; sleep 1.2; m=$(win); xdotool mousemove 972 696; eval "$CLICK"; sleep .8; k=$(win); xw_wait
[ "$n" -ge 1 ] && [ "$m" -ge 1 ] && [ "$k" -eq 0 ] || fail "조용해진 뒤 작은 띠를 거쳐 닫히지 않음($n $m $k)"
echo "persist ok"
# 작게 줄여 놓아도 단계가 오르면 다시 화면 전체로 뜬다
xw_run 9000 --level 2 --rise 3 || fail "rise"; sleep 1.2; eval "$WAKE"; xdotool key Escape; sleep 0.5; xw_shot "$XW/strip.png"; sleep 4; xw_shot "$XW/s.png"; xw_wait
[ -z "$(zbarimg --raw -q "$XW/strip.png")" ] && [ "$(zbarimg --raw -q "$XW/s.png")" = "$(cat $D/expect/normal-L3-ko.txt)" ] || fail "작은 띠에서 다시 커지지 않음"
xw_run 800 --level 3 --fixture record || fail "record"; [ -z "$(xdotool search --name '랜섬 경보기' 2>/dev/null)" ] || fail "기록만 하는 설정인데 창이 뜸"; xw_wait
grep -qx "RG UI 3" "$XW/log" || fail "기록만 할 때 RG UI 줄이 없음"
# 자동 멈춤: 아무도 없으면 정한 시간 뒤 스스로 멈추고, 마우스나 키보드를 쓰면 취소한다(시연은 범위 없이 초를 받는다)
act "RG AUTOSTOP fire" "sleep 2" --level 3 --auto 2
grep -qx "RG STOP dry hibernate" "$XW/log" || fail "자동 멈춤이 멈추기를 누르지 않음"
nostop "자동 멈춤 뒤 마우스" "xdotool mousemove 300 200; sleep .1; xdotool mousemove 330 220" --level 3 --auto 3
grep -qx "RG AUTOSTOP cancel input" "$XW/log" || { cat "$XW/log"; fail "마우스로 자동 멈춤이 취소되지 않음"; }
nostop "자동 멈춤 뒤 키" "xdotool key shift" --level 3 --auto 3
grep -qx "RG AUTOSTOP cancel input" "$XW/log" || { cat "$XW/log"; fail "키로 자동 멈춤이 취소되지 않음"; }
nostop "2단계에서는 자동 멈춤 없음" "sleep 2" --level 2 --auto 1
grep -q "RG AUTOSTOP start" "$XW/log" && fail "2단계에서 자동 멈춤이 시작됨"
nostop "단추 없는 화면의 자동 멈춤" "sleep 2" --level 3 --fixture nopower --auto 1
xw_run 3000 --level 3 --fixture record --auto 1 || fail "record auto"; xw_wait; grep -q "RG AUTOSTOP" "$XW/log" && fail "기록만 하는 설정에서 자동 멈춤이 돎"
xw_run 9500 --level 2 --rise 3 --auto 2 || fail "rise auto"; sleep 3; grep -q "RG AUTOSTOP start" "$XW/log" && fail "3단계가 되기 전에 셈"; xw_wait
grep -qx "RG AUTOSTOP fire" "$XW/log" || { cat "$XW/log"; fail "2단계에서 3단계로 오른 뒤 자동 멈춤이 없음"; }
grep -qx "RG AUTOSTOP on 2" "$XW/log" || fail "시작할 때 자동 멈춤 설정을 기록하지 않음"
echo "auto ok"
nostop "디스크 잠금 안내의 자동 멈춤" "sleep 2" --level 3 --fixture lock --auto 1
nostop "단추 없는 화면" "$WAKE; xdotool key Tab Return" --level 3 --fixture nopower
nostop "디스크 잠금 안내 화면" "$WAKE; xdotool mousemove 400 320; $CLICK; xdotool key Tab Return" --level 3 --fixture lock

bash tools/lsp-check.sh agent/ui || fail "언어 서버 진단"
echo "W1-04 ok"
