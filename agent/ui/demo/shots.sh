#!/bin/bash
# shots.sh <시연.exe> <저장 폴더> : 확인용 캡처를 모두 찍는다
EXE=$(realpath "$1"); mkdir -p "$2"; OUT=$(realpath "$2"); cd "$(dirname "$0")" || exit 1
XW=$(mktemp -d); . ./xwine.sh; trap 'xw_stop; rm -rf "$XW"' EXIT
xw_start || exit 1
one(){ local n=$1; shift; xw_run 1200 "$@" && xw_shot "$OUT/$n.png"; xw_wait; echo "$n"; }
for s in 800x600 1024x768 1920x1080; do
  xw_size $s
  for l in 1 2 3; do one "${s}-L$l-ko" --level $l; done
  one "${s}-L2-en" --level 2 --lang en
  for f in longpc nocontact nopower unplug; do one "${s}-L3-$f" --level 3 --fixture $f; done
done
xw_size 800x600; one 800x600-L3-longpc-en --level 3 --fixture longpc --lang en
xw_size 800x600 120; for l in 1 3; do one "800x600-120dpi-L$l-ko" --level $l; done
xw_size 1024x768 120; for l in 1 2; do one "1024x768-120dpi-L$l-ko" --level $l; done; one 1024x768-120dpi-L1-en --level 1 --lang en
xw_size 1024x768
hold(){ local n=$1 keys=$2; shift 2; xw_run 5000 "$@"; sleep 1.2; eval "$keys"; sleep 0.8; xw_shot "$OUT/$n.png"; xw_wait; echo "$n"; }
hold 1024x768-L3-pressed "xdotool key Return" --level 3
hold 1024x768-L3-pressed-en "xdotool key Return" --level 3 --lang en
hold 1024x768-L3-strip "xdotool key Escape" --level 3
hold 1024x768-L2-strip-en "xdotool key Escape" --level 2 --lang en
hold 1024x768-L2-focus-hide "xdotool key Tab" --level 2
hold 1024x768-L1-after-no "xdotool mousemove 800 692 mousedown 1; sleep .2; xdotool mouseup 1" --level 1
