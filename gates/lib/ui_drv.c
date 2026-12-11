/* 화면 모듈을 본체가 부르는 것과 같은 순서로 불러, 사건이 바뀔 때의 동작을 본다 */
#include <windows.h>
static DWORD drv_input; /* 시험이 넣는 마지막 입력 시각. 0 이면 입력 없음 */
static DWORD drv_last_input(DWORD fallback) { return drv_input ? drv_input : fallback; }
#define RG_UI_LAST_INPUT drv_last_input
#include "../../agent/ui/rg_ui.c"

struct rg_host { rg_cfg cfg; rg_incident inc; };
static struct rg_host H;
static int bad, stops, acks, autolog;
static char lastauto[48];

static void say(const char *s) {
  DWORD n;
  HANDLE o = GetStdHandle(STD_OUTPUT_HANDLE);
  WriteFile(o, s, (DWORD)strlen(s), &n, NULL);
  WriteFile(o, "\n", 1, &n, NULL);
}
void rg_ui_pcname(wchar_t *out, DWORD cap) { lstrcpynW(out, L"PC-TEST", (int)cap); }
const rg_cfg *rg_host_cfg(const rg_host *h) { return &h->cfg; }
const rg_incident *rg_host_incident(const rg_host *h) { return &h->inc; }
void rg_host_log(rg_host *h, const char *s) {
  (void)h;
  if (memcmp(s, "RG STOP", 7) == 0) stops++;
  if (memcmp(s, "RG AUTOSTOP", 11) == 0) { autolog++; lstrcpynA(lastauto, s, (int)sizeof lastauto); }
}
void rg_host_ack(rg_host *h) { (void)h; acks++; }

static void pump(void) {
  MSG m;
  while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
}
static void ticks(int level, int n) {
  static const int32_t feat[RG_NFEAT];
  rg_verdict v;
  memset(&v, 0, sizeof v);
  for (int i = 0; i < n; i++) {
    v.level = H.inc.level = level;
    rg_mod_ui.on_verdict(&H, &v, feat);
    rg_mod_ui.tick(&H, GetTickCount());
    pump(); Sleep(250); pump();
  }
}
static void incident(uint32_t id, int f1, int f2, int f5, uint32_t files, int keep) {
  static const SYSTEMTIME began = { 2026, 12, 4, 10, 14, 32, 0, 0 };
  memset(&H.inc, 0, sizeof H.inc);
  H.inc.id = id; H.inc.began = began; H.inc.fam[0] = f1; H.inc.fam[1] = f2; H.inc.fam[4] = f5; H.inc.files_est = files; H.inc.keep_on = keep;
}
static void over(void) { memset(&H.inc, 0, sizeof H.inc); ticks(0, 3); }
static void click(int id) { /* 한동안 자리에 있던 사람이 누른다 */
  RECT r;
  LPARAM at;
  if (g.wnd) UpdateWindow(g.wnd);
  pump();
  r = g.rects.hit[id];
  if (!g.wnd || !r.right) return;
  at = MAKELPARAM((r.left + r.right) / 2, (r.top + r.bottom) / 2);
  g.away = 0; g.since = GetTickCount() - 5000;
  SendMessageW(g.wnd, WM_LBUTTONDOWN, 0, at);
  if (g.wnd) SendMessageW(g.wnd, WM_LBUTTONUP, 0, at);
  pump();
}
static void check(int ok, const char *name) {
  char b[256];
  wsprintfA(b, "%s%s", ok ? "ok   " : "FAIL ", name);
  say(b);
  if (!ok) bad++;
}

int rg_main(int argc, wchar_t **argv) {
  (void)argc; (void)argv;
  memset(&H, 0, sizeof H);
  H.cfg.dry_stop = 1;
  lstrcpynW(H.cfg.contact_name, L"IT", 64);
  if (rg_mod_ui.init(&H)) return 2;

  incident(0x1111, 60, 0, 0, 37, 0); ticks(2, 3);
  check(g.mode == VIEW_FULL && g.view.stop, "level 2 shows the full screen with the stop button");
  over();
  check(g.mode == VIEW_FULL && g.shown == 2, "the warning stays after the incident ends");
  incident(0x2222, 0, 0, 40, 0, 1); ticks(1, 4);
  check(g.mode == VIEW_ASK && g.view.ask == ASK_LOCK && g.drawn == 0x2222, "a later lock-only incident replaces the old warning");
  incident(0x1111, 60, 0, 0, 37, 0); ticks(2, 3); H.inc.keep_on = 1; click(HIT_STOP); click(HIT_STOP);
  check(stops == 0, "the stop button does nothing while the advice is keep-on");
  H.inc.keep_on = 0; over(); g.shown = 0; hide();

  incident(0x3333, 0, 0, 40, 2, 1); ticks(2, 3); click(HIT_HIDE); ticks(2, 2);
  check(g.mode == VIEW_STRIP, "the person made the warning small");
  H.inc.keep_on = 0; H.inc.fam[0] = 35; ticks(2, 2);
  check(g.mode == VIEW_FULL && g.view.stop, "a change of advice brings the warning back");
  over(); g.shown = 0; hide();
  incident(0x3334, 0, 0, 40, 2, 1); ticks(2, 3); click(HIT_HIDE); ticks(1, 2); H.inc.keep_on = 0; H.inc.fam[0] = 35; ticks(1, 2);
  check(g.mode == VIEW_FULL && g.view.stop, "so does a change after the level has dropped");
  over(); g.shown = 0; hide();

  incident(0x4444, 0, 0, 40, 0, 1); ticks(1, 3); over();
  check(g.mode == VIEW_ASK, "the lock question stays until someone answers");
  click(HIT_YES);
  check(acks == 0 && g.mode == VIEW_NONE, "an answer to a finished incident is not applied to later ones");
  incident(0x5555, 0, 0, 40, 0, 1); ticks(1, 3); click(HIT_YES);
  check(acks == 1 && g.mode == VIEW_NONE, "an answer to the current incident is recorded");
  over();

  H.cfg.stop_action = 1;
  incident(0x6666, 60, 0, 0, 9, 0); ticks(2, 3); click(HIT_STOP);
  check(g.sure == 1 && stops == 0, "power-off asks once more at level 2");
  g.sure_at = GetTickCount() - 31000; ticks(2, 1);
  check(g.sure == 0 && g.view.sure == 0, "the second press expires");
  click(HIT_STOP);
  check(stops == 0, "one late press does not power off");
  click(HIT_STOP);
  check(stops == 1, "two presses do");

  /* 자동 멈춤: 3단계에서만 세고, 입력이 있으면 그 사건에서는 그만둔다 */
  H.cfg.stop_action = 0; over(); g.shown = 0; hide(); stops = 0;
  H.cfg.auto_stop_sec = 2; g.hib_ok = 1;
  incident(0x7001, 60, 0, 0, 9, 0); ticks(2, 12);
  check(g.autostate == AUTO_IDLE && autolog == 0 && stops == 0, "level 2 does not start the automatic stop");
  ticks(3, 2);
  check(g.autostate == AUTO_COUNT && g.view.autostop[0] && !lstrcmpA(lastauto, "RG AUTOSTOP start 2"), "level 3 starts a countdown that is shown on screen");
  ticks(3, 10);
  check(stops == 1 && g.autostate == AUTO_FIRED && g.pressed && !lstrcmpA(lastauto, "RG AUTOSTOP fire"), "with no input the computer stops itself");
  ticks(3, 4);
  check(stops == 1, "it stops only once");
  g.pressed = 0; refresh(1); /* 최대 절전에서 깨어난 것처럼 */
  check(!lstrcmpW(g.view.autostop, rg_str(RGS_AUTO_DONE, 0)), "after waking the screen says it stopped itself");
  ticks(3, 10);
  check(stops == 1, "and it does not stop again after waking");

  over(); g.shown = 0; hide(); stops = 0;
  incident(0x7002, 60, 0, 0, 9, 0); ticks(3, 3);
  check(g.autostate == AUTO_COUNT, "a new incident counts again");
  check((LONG)(g.shown_at - g.auto_at) >= 0, "drawing the countdown restarts the grace");
  drv_input = g.shown_at + 14; ticks(3, 2);
  check(g.autostate == AUTO_COUNT, "the mouse event that comes with a new window or the countdown text is not a person");
  ticks(3, 3); drv_input = GetTickCount(); ticks(3, 1);
  check(g.autostate == AUTO_OFF && !lstrcmpA(lastauto, "RG AUTOSTOP cancel input") && !lstrcmpW(g.view.autostop, rg_str(RGS_AUTO_OFF, 0)), "any input cancels it and the screen says so");
  ticks(3, 12);
  check(stops == 0 && g.autostate == AUTO_OFF, "after a cancel nothing stops the computer");
  drv_input = 0;

  over(); g.shown = 0; hide();
  incident(0x700A, 60, 0, 0, 9, 0); ticks(3, 2); click(HIT_HIDE); ticks(3, 1);
  check(g.autostate == AUTO_OFF && g.mode == VIEW_STRIP, "making the warning small is a person too");
  ticks(3, 10);
  check(stops == 0, "so the computer stays on");

  over(); g.shown = 0; hide();
  incident(0x700B, 60, 0, 0, 9, 0); ticks(3, 2);
  drv_input = g.auto_at - 0x80000010u; ticks(3, 6); /* 마지막 입력이 25일 넘게 전: 시계가 돌아 "센 뒤"로 보이면 안 된다 */
  check(g.autostate == AUTO_COUNT, "a computer idle for more than 25 days still counts");
  drv_input = 0;
  SendMessageW(g.wnd, WM_CLOSE, 0, 0); ticks(3, 1); /* Alt+F4 나 다른 프로그램이 닫으라고 함 */
  check(g.autostate == AUTO_OFF && g.mode == VIEW_STRIP, "closing the warning window is a person too");
  ticks(3, 10);
  check(stops == 0, "so the computer stays on after a close");

  over(); g.shown = 0; hide();
  H.cfg.auto_stop_sec = 0; /* 셈이 시작되기 전에 작게 줄여 둔 경고 */
  incident(0x700C, 60, 0, 0, 9, 0); ticks(3, 2); click(HIT_HIDE); H.cfg.auto_stop_sec = 2; ticks(3, 12);
  check(g.mode == VIEW_STRIP && g.autostate != AUTO_COUNT && stops == 0, "a warning made small never counts, so nothing stops unseen");

  over(); g.shown = 0; hide();
  incident(0x7003, 60, 0, 0, 9, 0); ticks(3, 3); click(HIT_STOP);
  check(stops == 1 && g.autostate == AUTO_DONE, "a person pressing stop ends the countdown");
  ticks(3, 10);
  check(stops == 1, "the countdown does not press stop a second time");

  over(); g.shown = 0; hide(); stops = 0;
  incident(0x7004, 60, 0, 0, 9, 0); ticks(3, 3); H.inc.keep_on = 1; ticks(3, 2);
  check(g.autostate == AUTO_IDLE && !lstrcmpA(lastauto, "RG AUTOSTOP cancel advice") && !g.view.autostop[0], "advice to keep the computer on pauses it without saying someone is here");
  ticks(3, 10);
  check(stops == 0, "and nothing stops the computer");
  H.inc.keep_on = 0; ticks(3, 2);
  check(g.autostate == AUTO_COUNT, "when the advice goes back to stop it counts again from the start");
  ticks(3, 10);
  check(stops == 1, "and then stops");
  stops = 0;

  over(); g.shown = 0; hide();
  incident(0x7005, 60, 0, 0, 9, 0); ticks(3, 3); over();
  check(g.autostate == AUTO_OFF && !lstrcmpA(lastauto, "RG AUTOSTOP cancel clear") && stops == 0, "an administrator clear cancels it");

  autolog = 0;
  H.cfg.no_poweroff = 1;
  incident(0x7006, 60, 0, 0, 9, 0); ticks(3, 12);
  check(autolog == 0 && stops == 0, "no countdown where the stop button is hidden");
  over(); g.shown = 0; hide(); H.cfg.no_poweroff = 0; H.cfg.stop_action = 2;
  incident(0x7007, 60, 0, 0, 9, 0); ticks(3, 12);
  check(autolog == 0 && stops == 0, "no countdown without a stop button");
  over(); g.shown = 0; hide(); H.cfg.stop_action = 0;
  incident(0x7008, 0, 0, 40, 0, 1); ticks(3, 12);
  check(autolog == 0 && stops == 0, "no countdown when the advice is to keep the computer on");
  over(); g.shown = 0; hide(); g.hib_ok = 0;
  incident(0x700B, 60, 0, 0, 9, 0); ticks(3, 12);
  check(autolog == 0 && stops == 0, "no countdown on a computer that cannot hibernate");
  over(); g.shown = 0; hide(); H.cfg.stop_action = 1;
  incident(0x700C, 60, 0, 0, 9, 0); ticks(3, 12);
  check(autolog == 2 && stops == 1, "unless the administrator chose power-off");
  over(); g.shown = 0; hide(); H.cfg.stop_action = 0; g.hib_ok = 1; autolog = 0; stops = 0; H.cfg.auto_stop_sec = 0;
  incident(0x7009, 60, 0, 0, 9, 0); ticks(3, 12);
  check(autolog == 0 && stops == 0, "nothing happens when the setting is off");
  rg_mod_ui.shutdown(&H);
  say(bad ? "UI DRIVER failed" : "UI DRIVER ok");
  return bad != 0;
}
