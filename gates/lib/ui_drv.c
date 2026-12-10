/* 화면 모듈을 본체가 부르는 것과 같은 순서로 불러, 사건이 바뀔 때의 동작을 본다 */
#include "../../agent/ui/rg_ui.c"

struct rg_host { rg_cfg cfg; rg_incident inc; };
static struct rg_host H;
static int bad, stops, acks;

static void say(const char *s) {
  DWORD n;
  HANDLE o = GetStdHandle(STD_OUTPUT_HANDLE);
  WriteFile(o, s, (DWORD)strlen(s), &n, NULL);
  WriteFile(o, "\n", 1, &n, NULL);
}
void rg_ui_pcname(wchar_t *out, DWORD cap) { lstrcpynW(out, L"PC-TEST", (int)cap); }
const rg_cfg *rg_host_cfg(const rg_host *h) { return &h->cfg; }
const rg_incident *rg_host_incident(const rg_host *h) { return &h->inc; }
void rg_host_log(rg_host *h, const char *s) { (void)h; if (memcmp(s, "RG STOP", 7) == 0) stops++; }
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
  rg_mod_ui.shutdown(&H);
  say(bad ? "UI DRIVER failed" : "UI DRIVER ok");
  return bad != 0;
}
