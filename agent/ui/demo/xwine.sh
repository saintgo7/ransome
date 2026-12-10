#!/bin/bash
# 시연 화면을 띄우고 찍는 함수 모음. 쓰기 전에 XW(작업 폴더)와 EXE 를 정한다.
# 다른 작업의 화면·wine 설정과 섞이지 않게 화면 번호와 WINEPREFIX 를 새로 만든다.
xw_start(){
  mkdir -p "$XW"; export WINEPREFIX=$XW/wp WINEARCH=win32 WINEDEBUG=-all WINEDLLOVERRIDES="mscoree,mshtml=" LANG=C.UTF-8
  rm -rf "$WINEPREFIX"
  local n; XW_PID=""
  for n in $(seq 79 89); do # 비어 있는 번호를 찾는다
    [ -e "/tmp/.X11-unix/X$n" ] && continue
    Xvfb ":$n" -screen 0 1920x1080x24 >/dev/null 2>&1 & XW_PID=$!
    sleep 1; kill -0 "$XW_PID" 2>/dev/null && [ -e "/tmp/.X11-unix/X$n" ] && break; XW_PID=""
  done
  [ -n "$XW_PID" ] || { echo "Xvfb 를 띄우지 못함"; return 1; }
  export DISPLAY=:$n
  timeout 180 wineboot -i >/dev/null 2>&1 || { echo "wineboot 실패"; return 1; }
  : > "$WINEPREFIX/drive_c/windows/Fonts/malgun.ttf"  # 맑은 고딕이 있는 것처럼 보이고 Noto 로 바꿔 그린다
  local f; for f in "Malgun Gothic" "Gulim" "Tahoma" "MS Shell Dlg"; do wine reg add 'HKCU\Software\Wine\Fonts\Replacements' /v "$f" /d "Noto Sans CJK KR" /f >/dev/null 2>&1; done
}
xw_stop(){ [ -n "${WINEPREFIX:-}" ] && timeout 20 wineserver -k 2>/dev/null; [ -n "${XW_PID:-}" ] && kill "$XW_PID" 2>/dev/null; rm -rf "$XW/wp"; }
xw_size(){ # <가로x세로> [dpi]
  [ "${XW_SIZE:-}" = "$1-${2:-96}" ] && return; XW_SIZE=$1-${2:-96}; XW_WH=$1
  wine reg add 'HKCU\Software\Wine\Explorer' /v Desktop /d "rg$1" /f >/dev/null 2>&1
  wine reg add 'HKCU\Software\Wine\Explorer\Desktops' /v "rg$1" /d "$1" /f >/dev/null 2>&1
  wine reg add 'HKCU\Control Panel\Desktop' /v LogPixels /t REG_DWORD /d "${2:-96}" /f >/dev/null 2>&1
  timeout 20 wineserver -k; sleep 0.5; xsetroot -solid black 2>/dev/null; return 0
}
xw_run(){ # <유지 ms> <시연 인자...> : 화면이 뜰 때까지 기다린다. 기록은 $XW/log
  local ms=$1 i; shift; : > "$XW/log"
  timeout 90 wine "$EXE" --run-ms "$ms" "$@" > "$XW/log" & XW_APP=$!
  for i in $(seq 400); do grep -q "RG DEMO shown" "$XW/log" && { sleep 0.4; return 0; }; sleep 0.1; done
  echo "화면이 뜨지 않음: $*"; return 1
}
xw_wait(){ wait "$XW_APP"; }
xw_shot(){ import -window root -crop "$XW_WH+0+0" +repage "$1"; }
