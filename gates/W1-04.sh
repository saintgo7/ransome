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

act(){ # <기대 기록> <누를 것> <시연 인자...>
  local want=$1 keys=$2; shift 2; xw_run 4000 "$@" || fail "$want"; sleep 1.2; eval "$keys"; xw_wait
  grep -qx "$want" "$XW/log" || { cat "$XW/log"; fail "기록에 '$want' 가 없음"; }; echo "act ok: $want"; }
xw_size 1024x768
act "RG STOP dry hibernate" "xdotool key Return" --level 3
act "RG STOP dry poweroff" "xdotool key Tab Tab space" --level 2 --fixture poweroff
act "RG STOP dry hibernate" "xdotool mousemove 400 320 mousedown 1; sleep .2; xdotool mouseup 1" --level 3
act "RG DEMO ack" "xdotool mousemove 800 646 mousedown 1; sleep .2; xdotool mouseup 1" --level 1
act "RG DEMO ack" "xdotool mousemove 800 545 click 1; sleep .3; xdotool key Tab; sleep .2; xdotool key Return" --level 1 # 제목 줄로 활성화한 뒤 키보드만
# 작게 줄여 놓아도 단계가 오르면 다시 화면 전체로 뜬다
xw_run 6000 --level 2 --rise 3 || fail "rise"; sleep 1.2; xdotool key Escape; sleep 0.5; xw_shot "$XW/strip.png"; sleep 2.5; xw_shot "$XW/s.png"; xw_wait
[ -z "$(zbarimg --raw -q "$XW/strip.png")" ] && [ "$(zbarimg --raw -q "$XW/s.png")" = "$(cat $D/expect/normal-L3-ko.txt)" ] || fail "작은 띠에서 다시 커지지 않음"
xw_run 800 --level 3 --fixture record || fail "record"; [ -z "$(xdotool search --name '랜섬 경보기' 2>/dev/null)" ] || fail "기록만 하는 설정인데 창이 뜸"; xw_wait
grep -qx "RG UI 3" "$XW/log" || fail "기록만 할 때 RG UI 줄이 없음"
xw_run 1200 --level 3 --fixture nopower && xdotool key Return && xw_wait; grep -q "RG STOP" "$XW/log" && fail "단추 없는 화면에서 멈추기가 눌림"

bash tools/lsp-check.sh agent/ui || fail "언어 서버 진단"
echo "W1-04 ok"
