/* 경고 화면 모듈: 단계에 따라 작은 질문 창, 전체 화면, 작은 띠를 바꿔 띄운다 */
#include <string.h>
#include "rg_strings.h"
#include "rg_qrtext.h"
#include "rg_ui_int.h"
#include <powrprof.h>

#define CLASS_NAME L"RgWarning"
#define REFRESH_MS 1000u /* 문서 수처럼 자주 바뀌는 내용을 다시 그리는 간격 */
#define AFTER_MS 30000u  /* [아니요] 뒤 안내를 두는 시간 */
#define CLICK_GUARD_MS 500u /* 막 뜬 화면에 잘못 들어온 누름을 버린다 */
#define KEY_GUARD_MS 1000u  /* 글을 치던 중이면 이만큼 조용해진 뒤에야 Enter 를 받는다 */
#define SURE_MS 30000u      /* "한 번 더 누르면" 상태를 이만큼만 둔다. 한참 뒤의 실수 한 번으로 꺼지지 않게 */
#define AWAY_MS 30000u      /* 이만큼 입력이 없었으면 아무도 없는 것으로 보고, 첫 입력은 화면을 깨우는 것으로만 받는다 */

/* 자동 멈춤(auto_stop_sec): 3단계 경고가 뜬 뒤 정한 시간 동안 키보드·마우스 입력이 없으면 멈추기를 스스로 누른다 */
enum { AUTO_IDLE, AUTO_COUNT, AUTO_OFF, AUTO_DONE, AUTO_FIRED }; /* DONE 사람이 눌렀음, FIRED 스스로 눌렀음 */
#define SHOW_GRACE_MS 1000u /* 창이 뜰 때 생기는 가짜 마우스 소식(wine 에서 약 0.1초 뒤)을 사람의 입력으로 치지 않는다 */

#ifndef RG_UI_LAST_INPUT
/* 이 세션의 마지막 키보드·마우스 입력 시각. 알 수 없으면 fallback */
static DWORD rg_ui_last_input(DWORD fallback) {
  LASTINPUTINFO li = { sizeof li, 0 };
  return GetLastInputInfo(&li) ? li.dwTime : fallback;
}
#define RG_UI_LAST_INPUT rg_ui_last_input
#endif

static struct {
  rg_host *h;
  HWND wnd;
  int mode, dpi, scale;
  int level, shown;          /* 방금 단계, 화면이 보여 주는 단계 */
  uint32_t id, acked, drawn; /* drawn 은 화면에 있는 사건. 조용해져 사건이 지워져도 그 내용을 그대로 둔다 */
  int pressed, sure, away, focus, down, shift, deliberate, beeps, keep_on;
  int autostate;             /* AUTO_* */
  uint32_t auto_id;          /* 자동 멈춤 상태가 가리키는 사건(화면의 사건) */
  DWORD auto_at;             /* 세기 시작한 때 */
  DWORD shown_at;            /* 창을 띄우거나 내용을 크게 바꿔 다시 그린 때. 그 직후의 입력 소식은 사람이 아니다(wine 에서 잼) */
  int touched;               /* 세는 동안 이 창에서 누르거나 친 것이 있다 */
  int hib_ok;                /* 이 PC 가 최대 절전을 할 수 있다(시작할 때 한 번 본다) */
  LPARAM at;                 /* 자리를 비웠을 때 마우스가 있던 곳. -1 이면 아직 모름 */
  DWORD since, refreshed, last_key, sure_at;
  rg_ui_view view;
  rg_ui_rects rects;
} g;

static void utf8(const wchar_t *s, char *out, int cap) {
  if (!WideCharToMultiByte(CP_UTF8, 0, s, -1, out, cap, NULL, NULL)) out[0] = '\0';
}

static void make_qr(const rg_cfg *c, const rg_incident *inc, int level, rg_ui_view *v) {
  static const short ACT[4][3] = {
    { RGS_QR_S1_STOP, RGS_QR_S2_UNPLUG, RGS_QR_S3_CALL }, { RGS_QR_A1_UNPLUG, RGS_QR_S1_STOP, RGS_QR_S3_CALL }, { RGS_QR_A1_UNPLUG, RGS_QR_A2_CALL, RGS_QR_A3_HANDS },
    { RGS_QR_L1_KEEP, RGS_QR_A1_UNPLUG, RGS_QR_A2_CALL }
  };
  char pc[256], contact[256], act[3][128];
  static uint8_t tmp[qrcodegen_BUFFER_LEN_FOR_VERSION(RG_UI_QR_MAXVER)];
  wchar_t name[64];
  rg_qrtext_in in;
  size_t n;
  rg_ui_pcname(name, 64);
  utf8(name, pc, sizeof pc);
  utf8(c->contact_phone[0] ? c->contact_phone : c->contact_name[0] ? c->contact_name : rg_str(RGS_CONTACT_DEFAULT, v->lang_en), contact, sizeof contact);
  in.level = level;
  in.year = inc->began.wYear; in.month = inc->began.wMonth; in.day = inc->began.wDay;
  in.hour = inc->began.wHour; in.minute = inc->began.wMinute;
  in.files = inc->files_est; in.id = inc->id; in.fam = inc->fam;
  in.pc = pc; in.contact = contact;
  for (int i = 0; i < 3; i++) {
    utf8(rg_str(ACT[v->ask == ASK_LOCK ? 3 : !v->stop ? 2 : v->unplug_first ? 1 : 0][i], v->lang_en), act[i], sizeof act[i]);
    act[i][0] = (char)('1' + i); /* 뽑기가 먼저면 같은 문구의 번호만 바뀐다 */
    in.act[i] = act[i];
  }
  n = rg_qrtext(&in, v->qr_text);
  memcpy(tmp, v->qr_text, n);
  if (!qrcodegen_encodeBinary(tmp, n, v->qr, qrcodegen_Ecc_MEDIUM, 1, RG_UI_QR_MAXVER, qrcodegen_Mask_AUTO, false)) rg_host_log(g.h, "RG ERROR ui-qr");
}

void rg_ui_make_view(const rg_cfg *c, const rg_incident *inc, int level, int pressed, rg_ui_view *v) {
  wchar_t phone[32], names[256];
  int n = 0;
  memset(v, 0, sizeof *v);
  v->level = level;
  v->lang_en = c->lang_en;
  v->stop = !c->no_poweroff && c->stop_action != 2 && !inc->keep_on;
  v->ask = inc->keep_on ? ASK_LOCK : inc->fam[4] && !inc->files_est && !(inc->fam[0] | inc->fam[1] | inc->fam[2] | inc->fam[3]) ? ASK_CMD : ASK_FILES;
  v->unplug_first = c->unplug_first;
  v->pressed = pressed;
  if (v->ask == ASK_LOCK) lstrcpynW(v->why, rg_str(RGS_WHY_LOCK, c->lang_en), (int)(sizeof v->why / sizeof v->why[0]));
  else if (inc->files_est > 0) wsprintfW(v->why, rg_str(v->stop ? RGS_WHY_FMT : RGS_WHY_KEEPON_FMT, c->lang_en), inc->files_est);
  else lstrcpynW(v->why, rg_str(v->stop ? RGS_WHY_ZERO : RGS_WHY_ZERO_KEEPON, c->lang_en), (int)(sizeof v->why / sizeof v->why[0]));
  lstrcpynW(phone, c->contact_phone, 32);
  for (wchar_t *p = phone; *p; p++) if (*p == L' ') *p = 0xA0; /* 전화번호가 두 줄로 나뉘지 않게 */
  wsprintfW(v->call, rg_str(v->stop ? RGS_STEP_CALL_FMT : RGS_STEP_CALL_ONLY_FMT, c->lang_en),
            c->contact_name[0] ? c->contact_name : rg_str(RGS_CONTACT_DEFAULT, c->lang_en), phone);
  for (int i = lstrlenW(v->call); i > 0 && v->call[i - 1] == L' '; i--) v->call[i - 1] = 0;
  for (int i = 0; i < inc->nsus && i < RG_MAX_SUSPECTS; i++) n += wsprintfW(names + n, i ? L", %s" : L"%s", inc->sus[i].image);
  if (n) wsprintfW(v->suspect, rg_str(RGS_SUSPECT_FMT, c->lang_en), names);
  wsprintfW(v->when, L"%04d-%02d-%02d %02d:%02d", inc->began.wYear, inc->began.wMonth, inc->began.wDay, inc->began.wHour, inc->began.wMinute);
  v->lan = inc->lan_sent > 0 ? RGS_LAN_SENT : inc->lan_sent < 0 ? RGS_LAN_FAIL : RGS_LAN_OFF;
  make_qr(c, inc, level, v);
}

void rg_ui_auto_text(rg_ui_view *v, int left) {
  if (left > 0) wsprintfW(v->autostop, rg_str(RGS_AUTO_FMT, v->lang_en), (unsigned)left);
  else if (left < 0) lstrcpynW(v->autostop, rg_str(left == -1 ? RGS_AUTO_OFF : RGS_AUTO_DONE, v->lang_en), (int)(sizeof v->autostop / sizeof v->autostop[0]));
  else v->autostop[0] = 0;
}

/* 자동 멈춤이 할 수 있는 동작이 있는가: 최대 절전, 또는 관리자가 고른 전원 끄기. 최대 절전이 안 될 때 몰래 전원을 끄지 않는다 */
static int auto_can_act(const rg_cfg *c) { return c->stop_action == 1 || (c->stop_action == 0 && g.hib_ok); }

/* 화면에 보일 자동 멈춤 줄. 남은 초는 1 아래로 내려가지 않는다 */
static int auto_left(int stop) {
  if (g.autostate == AUTO_COUNT && !g.pressed) {
    int sec = rg_host_cfg(g.h)->auto_stop_sec, left = sec - (int)((GetTickCount() - g.auto_at) / 1000u);
    return left < 1 ? 1 : left;
  }
  if (g.auto_id != g.drawn) return 0;
  if (g.autostate == AUTO_FIRED && !g.pressed) return -2; /* 스스로 멈춘 뒤 다시 켜졌다 */
  return g.autostate == AUTO_OFF && stop ? -1 : 0;
}

static DWORD style(int mode) { return mode == VIEW_ASK || mode == VIEW_AFTER ? WS_POPUP | WS_CAPTION | WS_SYSMENU : WS_POPUP; }
#define EXSTYLE (WS_EX_TOPMOST | WS_EX_APPWINDOW)

/* 창 자리. 전체 화면은 사용자가 보고 있던 모니터, 나머지는 작업 영역의 오른쪽 아래 */
static RECT place(int mode, HWND near_wnd) {
  RECT r = { 0, 0, 0, 0 }, wa;
  rg_ui_canvas cv = { 0 };
  rg_ui_rects rr;
  SIZE z;
  HDC dc;
  if (mode == VIEW_FULL) {
    MONITORINFO mi;
    mi.cbSize = sizeof mi;
    if (GetMonitorInfoW(MonitorFromWindow(near_wnd, MONITOR_DEFAULTTOPRIMARY), &mi)) return mi.rcMonitor;
    r.right = GetSystemMetrics(SM_CXSCREEN); r.bottom = GetSystemMetrics(SM_CYSCREEN);
    return r;
  }
  if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0)) { wa.left = wa.top = 0; wa.right = GetSystemMetrics(SM_CXSCREEN); wa.bottom = GetSystemMetrics(SM_CYSCREEN); }
  if (wa.bottom == GetSystemMetrics(SM_CYSCREEN)) wa.bottom -= GetSystemMetrics(SM_CYCAPTION) + 8; /* 자동 숨김 작업 표시줄에 덮이지 않게 */
  cv.scale = g.scale;
  cv.w = MulDiv(400, g.scale, 100); cv.h = MulDiv(60, g.scale, 100);
  dc = GetDC(NULL);
  cv.dc = dc;
  rg_ui_render(&cv, mode, &g.view, &rr, &z);
  ReleaseDC(NULL, dc);
  r.right = z.cx; r.bottom = z.cy;
  AdjustWindowRectEx(&r, style(mode), FALSE, EXSTYLE);
  OffsetRect(&r, wa.right - r.right - 8, wa.bottom - r.bottom - 8);
  return r;
}

static void fit(HWND w, int limit) {
  RECT c;
  HDC dc = GetDC(w);
  GetClientRect(w, &c);
  g.scale = rg_ui_fit(dc, c.right, c.bottom, &g.view, limit);
  ReleaseDC(w, dc);
}

static void hide(void) {
  HWND w = g.wnd;
  g.wnd = NULL;
  g.mode = VIEW_NONE;
  if (w) DestroyWindow(w);
}

static void show(int mode) {
  LASTINPUTINFO li = { sizeof li, 0 };
  RECT r;
  HWND old = g.wnd;
  g.scale = MulDiv(g.dpi, 100, 96);
  r = place(mode, GetForegroundWindow());
  g.mode = mode;
  g.down = g.shift = g.deliberate = 0;
  g.focus = HIT_NONE; /* 멈추기는 Tab 으로 고른 뒤에만 키보드로 눌린다 */
  g.sure = g.view.sure = 0;
  g.since = g.last_key = g.shown_at = GetTickCount();
  g.away = GetLastInputInfo(&li) && g.since - li.dwTime >= AWAY_MS;
  g.at = -1;
  g.wnd = CreateWindowExW(EXSTYLE, CLASS_NAME, rg_str(RGS_APP_NAME, g.view.lang_en), style(mode), r.left, r.top, r.right - r.left, r.bottom - r.top, NULL, NULL, GetModuleHandleW(NULL), NULL);
  if (!g.wnd) rg_host_log(g.h, "RG ERROR ui-window");
  else if (mode == VIEW_FULL) {
    fit(g.wnd, 1000);
    ShowWindow(g.wnd, SW_SHOW);
    BringWindowToTop(g.wnd);
    if (SetForegroundWindow(g.wnd)) SetFocus(g.wnd);
    else {
      FLASHWINFO f = { sizeof f, NULL, FLASHW_ALL | FLASHW_TIMERNOFG, 0, 0 };
      f.hwnd = g.wnd;
      FlashWindowEx(&f);
    }
  } else ShowWindow(g.wnd, SW_SHOWNOACTIVATE);
  if (g.wnd) UpdateWindow(g.wnd);
  if (old) DestroyWindow(old); /* 먼저 없애면 다른 프로그램이 앞으로 나오고 우리는 앞에 설 권한을 잃는다 */
}

/* force 2 는 지금 사건을 새로 화면에 올린다 */
static void refresh(int force) {
  static rg_ui_view next;
  const rg_incident *inc = rg_host_incident(g.h);
  int grew;
  if (force == 2) g.drawn = inc->id;
  if (inc->id && inc->id == g.drawn) rg_ui_make_view(rg_host_cfg(g.h), inc, g.shown, g.pressed, &next);
  else { next = g.view; next.pressed = g.pressed; }
  next.sure = g.sure;
  next.quiet = g.level == 0;
  rg_ui_auto_text(&next, auto_left(next.stop));
  g.refreshed = GetTickCount();
  if (force) g.shown_at = g.refreshed; /* 셈 문구가 처음 들어갈 때도 가짜 입력 소식이 온다 */
  if (!force && memcmp(&next, &g.view, sizeof next) == 0) return;
  grew = next.quiet != g.view.quiet;
  g.view = next;
  if (g.mode == VIEW_STRIP && grew) show(VIEW_STRIP); /* [닫기]가 들어갈 자리 */
  if (g.mode == VIEW_FULL && g.wnd) {
    fit(g.wnd, force ? 1000 : g.scale); /* 숫자가 바뀔 때마다 글자 크기가 흔들리지 않게 줄이기만 한다 */
    InvalidateRect(g.wnd, NULL, FALSE);
  }
}

static void press(int may_cut) {
  g.sure = 0;
  g.pressed = 1;
  g.focus = HIT_NONE;
  refresh(1);
  UpdateWindow(g.wnd); /* 꺼지기 전에 안내부터 보인다 */
  if (rg_ui_stop(g.h, may_cut)) { g.pressed = 0; g.away = 1; refresh(1); } /* 최대 절전에서 깨어남 */
}

static void stop(void) {
  if (rg_host_incident(g.h)->keep_on) return; /* 끝난 사건의 화면이 남아 있어도, 지금 켜 두어야 하면 끄지 않는다 */
  /* "일 수 있습니다" 단계에서 저장하지 않은 작업까지 잃을 때만 한 번 더 묻는다 */
  if (!g.sure && g.shown < 3 && rg_ui_stop_cuts(rg_host_cfg(g.h))) { g.sure = 1; g.sure_at = GetTickCount(); refresh(1); return; }
  if (g.autostate == AUTO_COUNT) g.autostate = AUTO_DONE;
  press(1);
}

static void auto_end(int state, const char *line) {
  g.autostate = state;
  rg_host_log(g.h, line);
  refresh(1);
}

/* 3단계 경고가 멈추기 단추와 함께 떠 있는 동안 센다. 사람이 키보드나 마우스를 쓰면 그 사건에서는 다시 세지 않는다.
   센 뒤에 새 사건이 와도 이어서 센다: 잠깐씩 쉬는 공격이 사건을 새로 만들어 시간을 되돌리지 못하게 */
static void auto_stop(void) {
  const rg_cfg *c = rg_host_cfg(g.h);
  DWORD now = GetTickCount();
  int can;
  if (c->auto_stop_sec <= 0 || c->record_only) return;
  if (g.drawn != g.auto_id) {
    g.auto_id = g.drawn;
    if (g.autostate != AUTO_COUNT) g.autostate = AUTO_IDLE;
  }
  can = g.shown >= 3 && g.mode == VIEW_FULL && g.view.stop && !g.pressed && !rg_host_incident(g.h)->keep_on && auto_can_act(c);
  if (g.autostate == AUTO_IDLE) {
    char line[48];
    if (!can) return;
    g.autostate = AUTO_COUNT;
    g.auto_at = now;
    g.touched = 0;
    wsprintfA(line, "RG AUTOSTOP start %d", c->auto_stop_sec);
    rg_host_log(g.h, line);
    refresh(1);
    return;
  }
  if (g.autostate != AUTO_COUNT) return;
  {
    /* 이 창이 받은 입력, 또는 다른 창에 들어간 입력(창이 막 뜬 때의 가짜 소식은 뺀다) */
    /* 나이(지금까지 지난 ms)로 견준다: 25일 넘게 입력이 없던 PC 에서도 49.7일마다 도는 시계에 속지 않게 */
    DWORD age = now - RG_UI_LAST_INPUT(g.auto_at), since_show = now - g.shown_at;
    if (g.touched || (age < now - g.auto_at && since_show > SHOW_GRACE_MS && age < since_show - SHOW_GRACE_MS)) { auto_end(AUTO_OFF, "RG AUTOSTOP cancel input"); return; }
  }
  if (g.shown < 3) { auto_end(AUTO_OFF, "RG AUTOSTOP cancel clear"); return; } /* 관리자 해제 */
  if (!can) { auto_end(AUTO_IDLE, "RG AUTOSTOP cancel advice"); return; } /* 권고가 다시 멈추기로 돌아오면 처음부터 센다 */
  if (now - g.auto_at < (DWORD)c->auto_stop_sec * 1000u) { refresh(0); return; }
  g.autostate = AUTO_FIRED;
  rg_host_log(g.h, "RG AUTOSTOP fire");
  press(c->stop_action == 1); /* 최대 절전이 실패해도 전원 끄기로 넘어가지 않는다(관리자가 전원 끄기를 고른 PC 만) */
}

static void act(int id) {
  switch (id) {
    case HIT_STOP: stop(); break;
    case HIT_HIDE: show(VIEW_STRIP); break;
    case HIT_SHOW: show(VIEW_FULL); break;
    case HIT_YES: /* 화면에 있던 사건이 이미 끝났으면 대답을 다음 사건에 적용하지 않는다 */
      g.acked = g.drawn; g.shown = 0; hide();
      if (rg_host_incident(g.h)->id == g.drawn) rg_host_ack(g.h);
      break;
    case HIT_NO: show(VIEW_AFTER); break;
    case HIT_CLOSE: g.shown = 0; hide(); break;
    default: break;
  }
}

static int hit(LPARAM at) {
  POINT p;
  p.x = (short)LOWORD(at); p.y = (short)HIWORD(at);
  for (int i = 1; i < HIT_COUNT; i++) if (PtInRect(&g.rects.hit[i], p)) return i;
  return HIT_NONE;
}

static void move_focus(int step) {
  for (int i = 0; i < HIT_COUNT; i++) {
    g.focus = (g.focus + step + HIT_COUNT) % HIT_COUNT;
    if (g.focus && g.rects.hit[g.focus].right) return;
  }
  g.focus = HIT_NONE;
}

/* 자리를 비운 사이에 뜬 화면이면 이번 입력은 깨우는 것으로만 쓴다 */
static int woke(void) {
  if (g.autostate == AUTO_COUNT) g.touched = 1;
  if (!g.away) return 0;
  g.away = 0;
  g.since = GetTickCount();
  return 1;
}

static void key(HWND w, WPARAM k, LPARAM info) {
  DWORD now = GetTickCount();
  int calm;
  if (g.autostate == AUTO_COUNT) g.touched = 1;
  if (woke()) return;
  calm = g.deliberate || (now - g.since >= KEY_GUARD_MS && now - g.last_key >= KEY_GUARD_MS);
  g.last_key = now;
  switch (k) {
    case VK_TAB: case VK_LEFT: case VK_RIGHT: case VK_UP: case VK_DOWN:
      g.deliberate = 1;
      move_focus(k == VK_LEFT || k == VK_UP || (k == VK_TAB && g.shift) ? -1 : 1);
      InvalidateRect(w, NULL, FALSE);
      break;
    case VK_RETURN: case VK_SPACE:
      if (calm && !(info & (1L << 30))) act(g.focus ? g.focus : g.mode == VIEW_STRIP ? HIT_SHOW : HIT_NONE);
      break;
    case VK_SHIFT: g.shift = 1; break;
    case VK_ESCAPE: if (calm) PostMessageW(w, WM_CLOSE, 0, 0); break;
    default: break;
  }
}

static void paint(HWND w) {
  PAINTSTRUCT ps;
  RECT c;
  rg_ui_canvas cv = { 0 };
  SIZE z;
  HDC dc = BeginPaint(w, &ps), mem = CreateCompatibleDC(dc);
  HBITMAP bmp;
  HGDIOBJ old = NULL;
  GetClientRect(w, &c);
  bmp = CreateCompatibleBitmap(dc, c.right, c.bottom);
  if (mem && bmp) old = SelectObject(mem, bmp);
  cv.dc = old ? mem : dc;
  cv.w = c.right; cv.h = c.bottom; cv.scale = g.scale; cv.focus = g.focus; cv.down = g.down; cv.draw = 1;
  rg_ui_render(&cv, g.mode, &g.view, &g.rects, &z);
  if (old) {
    BitBlt(dc, 0, 0, c.right, c.bottom, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old);
  }
  if (bmp) DeleteObject(bmp);
  if (mem) DeleteDC(mem);
  EndPaint(w, &ps);
}

static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
  int id;
  switch (m) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: if (w != g.wnd) break; paint(w); return 0;
    case WM_LBUTTONDOWN:
      if (w == g.wnd && g.autostate == AUTO_COUNT) g.touched = 1;
      if (w != g.wnd || woke() || GetTickCount() - g.since < CLICK_GUARD_MS) return 0;
      g.down = hit(lp);
      if (g.down) { g.focus = g.down; SetCapture(w); InvalidateRect(w, NULL, FALSE); }
      return 0;
    case WM_LBUTTONUP:
      id = g.down;
      if (!id) return 0;
      g.down = HIT_NONE;
      ReleaseCapture();
      InvalidateRect(w, NULL, FALSE);
      if (hit(lp) == id) act(id);
      return 0;
    case WM_SETCURSOR: if (LOWORD(lp) == HTCLIENT) return 1; break; /* 모양은 WM_MOUSEMOVE 에서 정한다 */
    case WM_MOUSEMOVE:
      if (g.away) { /* 창이 뜰 때도 오는 소식이라 정말 움직였을 때만 */
        if (g.at == -1) g.at = lp;
        else if (g.at != lp) woke();
      }
      SetCursor(LoadCursorW(NULL, hit(lp) ? (LPCWSTR)IDC_HAND : (LPCWSTR)IDC_ARROW)); return 0;
    case WM_KEYUP: if (wp == VK_SHIFT) g.shift = 0; return 0;
    case WM_KEYDOWN: if (w == g.wnd) key(w, wp, lp); return 0;
    case WM_SYSKEYDOWN: if (w == g.wnd && g.autostate == AUTO_COUNT) g.touched = 1; break; /* Alt+F4 등. 기본 처리는 그대로 */
    case WM_CLOSE: /* 완전히 닫히지 않는다 */
      if (g.autostate == AUTO_COUNT) g.touched = 1;
      if (g.mode == VIEW_FULL) show(VIEW_STRIP);
      else if (g.mode != VIEW_STRIP) hide();
      else if (g.level == 0) act(HIT_CLOSE);
      return 0;
    case WM_DISPLAYCHANGE: case WM_SETTINGCHANGE:
      if (w == g.wnd) {
        RECT r;
        if (g.mode != VIEW_FULL) g.scale = MulDiv(g.dpi, 100, 96);
        r = place(g.mode, w);
        MoveWindow(w, r.left, r.top, r.right - r.left, r.bottom - r.top, FALSE);
        if (g.mode == VIEW_FULL) fit(w, 1000);
        InvalidateRect(w, NULL, FALSE);
      }
      return 0;
    case WM_DESTROY: if (w == g.wnd) g.wnd = NULL; return 0; /* 남이 없앤 창은 다음 계산 때 다시 띄운다 */
    default: break;
  }
  return DefWindowProcW(w, m, wp, lp);
}

static int init(rg_host *h) {
  WNDCLASSEXW c;
  HDC dc;
  memset(&g, 0, sizeof g);
  g.h = h;
  g.level = -1;
  if (rg_host_cfg(h)->record_only) return 0;
  g.hib_ok = IsPwrHibernateAllowed() != 0;
  if (rg_host_cfg(h)->auto_stop_sec > 0) {
    char line[48];
    if (auto_can_act(rg_host_cfg(h))) wsprintfA(line, "RG AUTOSTOP on %d", rg_host_cfg(h)->auto_stop_sec);
    else lstrcpynA(line, "RG AUTOSTOP off no-hibernate", (int)sizeof line);
    if (rg_host_cfg(h)->stop_action == 2 || rg_host_cfg(h)->no_poweroff) lstrcpynA(line, "RG AUTOSTOP off no-button", (int)sizeof line);
    rg_host_log(h, line);
  }
  {
    /* 비스타부터는 이 선언이 없으면 윈도가 화면을 늘려 글자와 QR 이 흐려진다 */
    HMODULE u = GetModuleHandleW(L"user32.dll");
    BOOL(WINAPI *aware)(void) = u ? (BOOL(WINAPI *)(void))(void *)GetProcAddress(u, "SetProcessDPIAware") : NULL;
    if (aware) aware();
  }
  dc = GetDC(NULL);
  g.dpi = GetDeviceCaps(dc, LOGPIXELSY);
  ReleaseDC(NULL, dc);
  rg_ui_font_init();
  memset(&c, 0, sizeof c);
  c.cbSize = sizeof c;
  c.lpfnWndProc = proc;
  c.hInstance = GetModuleHandleW(NULL);
  c.hIcon = LoadIconW(NULL, (LPCWSTR)IDI_WARNING);
  c.lpszClassName = CLASS_NAME;
  return RegisterClassExW(&c) ? 0 : -1;
}

static void on_verdict(rg_host *h, const rg_verdict *v, const int32_t feat[RG_NFEAT]) {
  const rg_incident *inc = rg_host_incident(h);
  char line[16] = "RG UI 0";
  int was = g.level, fresh = v->level > 0 && inc->id != g.id, rose, changed = 0;
  (void)feat;
  rose = v->level > was || fresh;
  if (v->level > 0 && inc->keep_on != g.keep_on) { /* 권하는 행동이 바뀌면, 답했거나 작게 줄였어도 다시 알린다 */
    rose = changed = 1;
    g.acked = 0;
    if (inc->keep_on && inc->id != g.drawn) g.shown = 0; /* 끝난 사건의 경고가 지금의 안내를 가리지 않게 */
  }
  g.keep_on = inc->keep_on;
  g.level = v->level;
  if (v->level > 0) g.id = inc->id;
  if (v->level != was || fresh) {
    line[6] = (char)('0' + v->level);
    rg_host_log(h, line);
  }
  if (rg_host_cfg(h)->record_only) return;

  if (v->level > g.shown || (was == 3 && v->level < 3)) g.shown = v->level; /* 3단계는 관리자 해제로만 내려간다 */
  else if (v->level == 0 && g.shown == 1 && !(g.mode && g.view.ask == ASK_LOCK)) g.shown = 0; /* 2단계와 잠금 안내는 조용해져도 사람이 닫을 때까지 둔다 */
  if (g.shown == 0) { if (g.mode) hide(); return; }

  if (rose && (v->level >= 2 || (changed && g.shown >= 2))) {
    g.pressed = 0;
    refresh(2);
    show(VIEW_FULL);
    MessageBeep(v->level >= 3 ? MB_ICONHAND : MB_ICONEXCLAMATION);
    g.beeps = v->level >= 3 ? 8 : 4;
  } else if (rose && g.shown == 1 && g.acked != g.id) {
    refresh(2);
    show(VIEW_ASK);
    MessageBeep(MB_ICONEXCLAMATION);
  } else if (g.shown < 2 && g.mode >= VIEW_FULL) hide();
  else if (g.mode && !g.wnd) show(g.mode);
  else if (g.mode && GetTickCount() - g.refreshed >= REFRESH_MS) refresh(0);
}

static void tick(rg_host *h, uint32_t now) {
  (void)h; (void)now;
  /* Beep 은 소리가 끝날 때까지 멈추므로 한 번에 40ms 씩 나누어 낸다 */
  if (g.beeps > 0) Beep(g.beeps-- & 1 ? 784 : 1047, 40);
  if (g.sure && GetTickCount() - g.sure_at >= SURE_MS) { g.sure = 0; refresh(1); }
  if (g.mode == VIEW_AFTER && g.view.ask != ASK_LOCK && GetTickCount() - g.since >= AFTER_MS) hide();
  auto_stop();
}

static void shut(rg_host *h) {
  (void)h;
  hide();
  UnregisterClassW(CLASS_NAME, GetModuleHandleW(NULL));
}

const rg_module rg_mod_ui = { "ui", init, tick, on_verdict, shut };
