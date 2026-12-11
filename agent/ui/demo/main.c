/* 화면 시연. 가짜 호스트로 경고 화면만 띄운다. 최종 에이전트에는 들어가지 않는다 */
#include <string.h>
#include "../rg_ui_int.h"

extern const rg_module rg_mod_ui;
struct rg_host { rg_cfg cfg; rg_incident inc; int quit; };
static rg_host H;
static const wchar_t *pc = L"PC-MINWON-03";

void rg_ui_pcname(wchar_t *out, DWORD cap) { lstrcpynW(out, pc, (int)cap); }
const rg_cfg *rg_host_cfg(const rg_host *h) { return &h->cfg; }
const rg_incident *rg_host_incident(const rg_host *h) { return &h->inc; }
void rg_host_log(rg_host *h, const char *s) {
  DWORD n;
  HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
  (void)h;
  WriteFile(out, s, (DWORD)strlen(s), &n, NULL);
  WriteFile(out, "\n", 1, &n, NULL);
}
void rg_host_ack(rg_host *h) { rg_host_log(h, "RG DEMO ack"); }

static int is(const wchar_t *a, const wchar_t *b) { return lstrcmpW(a, b) == 0; }
static int number(const wchar_t *s) { int v = 0; while (*s >= L'0' && *s <= L'9') v = v * 10 + (*s++ - L'0'); return v; }

static int fixture(const wchar_t *f) {
  rg_cfg *c = &H.cfg;
  rg_incident *i = &H.inc;
  static const SYSTEMTIME began = { 2026, 12, 4, 10, 14, 32, 5, 0 };
  static const int32_t fam[9] = { 60, 55, 0, 25, 0, 0, 0, 0, 0 };
  memset(c, 0, sizeof *c); memset(i, 0, sizeof *i);
  c->dry_stop = 1; /* 시연은 절대 끄지 않는다 */
  lstrcpynW(c->contact_name, L"전산실 김하늘", 64);
  lstrcpynW(c->contact_phone, L"061-123-4567", 32);
  i->id = 0x1A2B3C4Du; i->began = began; i->files_est = 37; i->nsus = 1; i->lan_sent = 1;
  memcpy(i->fam, fam, sizeof fam);
  lstrcpynW(i->sus[0].image, L"invoice_2026.exe", 64);
  if (is(f, L"normal")) return 1;
  if (is(f, L"longpc")) { /* 글이 300바이트를 넘어 줄여야 하는 경우 */
    pc = L"민원봉사과-2층-통합민원발급창구-주민등록담당-컴퓨터-03";
    lstrcpynW(c->contact_name, L"정보통신담당관실 유지보수 협력업체 야간당직 책임자 남궁하늘별", 64);
    lstrcpynW(c->contact_phone, L"061-123-4567 내선 12345", 32);
    i->files_est = 4294967295u; i->nsus = 3; i->lan_sent = -1;
    for (int k = 0; k < 9; k++) i->fam[k] = 5;
    for (int k = 0; k < 3; k++) lstrcpynW(i->sus[k].image, L"아주_긴_이름의_프로그램_견적서_최종본_2026년_12월_수정.pdf.exe", 64);
    return 1;
  }
  if (is(f, L"nocontact")) { c->contact_name[0] = c->contact_phone[0] = 0; i->lan_sent = 0; i->nsus = 0; return 1; }
  if (is(f, L"nopower")) { c->no_poweroff = 1; return 1; }
  if (is(f, L"nobutton")) { c->stop_action = 2; return 1; }
  if (is(f, L"poweroff")) { c->stop_action = 1; return 1; }
  if (is(f, L"unplug")) { c->unplug_first = 1; return 1; }
  if (is(f, L"zero")) { i->files_est = 0; return 1; }
  if (is(f, L"cmd")) { memset(i->fam, 0, sizeof i->fam); i->fam[4] = 40; i->files_est = 0; return 1; }
  if (is(f, L"lock")) { memset(i->fam, 0, sizeof i->fam); i->fam[4] = 40; i->files_est = 0; i->keep_on = 1; return 1; }
  if (is(f, L"record")) { c->record_only = 1; return 1; }
  return 0;
}

static int clear_of(const RECT *a, const RECT *b) { return a->right <= b->left || b->right <= a->left || a->bottom <= b->top || b->bottom <= a->top; }

/* 화면 크기 × 자료 × 언어마다 자리만 계산해 잘림과 겹침이 없는지 본다 */
static int check(void) {
  static const short SIZE_LIST[][2] = { { 800, 600 }, { 1024, 600 }, { 1024, 768 }, { 1152, 864 }, { 1280, 720 }, { 1280, 1024 }, { 1366, 768 }, { 1440, 900 }, { 1600, 900 }, { 1680, 1050 }, { 1920, 1080 }, { 768, 1024 } };
  static const wchar_t *const FIX[] = { L"normal", L"longpc", L"nocontact", L"nopower", L"unplug", L"zero", L"lock" };
  static rg_ui_view v;
  HDC dc = CreateCompatibleDC(NULL);
  int bad = 0, lowest = 1000;
  rg_ui_font_init();
  for (int f = 0; f < 7; f++) for (int s = 0; s < 12; s++) for (int k = 0; k < 16; k++) {
    char line[160];
    rg_ui_rects r;
    SIZE z;
    rg_ui_canvas cv = { dc, SIZE_LIST[s][0], SIZE_LIST[s][1], 0, 0, 0, 0 };
    int ok;
    fixture(FIX[f]);
    H.cfg.lang_en = k & 1;
    rg_ui_make_view(&H.cfg, &H.inc, k & 2 || k >= 10 ? 3 : 2, k >> 2 == 1, &v);
    v.sure = k == 8 || k == 9;
    if (k >= 10) rg_ui_auto_text(&v, k < 12 ? 3600 : k < 14 ? -1 : -2); /* 자동 멈춤 줄: 가장 긴 남은 시간, 취소됨, 다시 켜짐 */
    cv.scale = rg_ui_fit(dc, cv.w, cv.h, &v, 1000);
    ok = rg_ui_render(&cv, VIEW_FULL, &v, &r, &z);
    ok = ok && clear_of(&r.body, &r.side) && clear_of(&r.body, &r.foot) && clear_of(&r.side, &r.foot) && clear_of(&r.band, &r.body) && clear_of(&r.band, &r.side);
    ok = ok && r.body.left >= 0 && r.side.right <= cv.w && r.foot.bottom <= cv.h && r.hit[HIT_HIDE].top >= r.foot.top && cv.scale >= 80;
    if (s == 0 && cv.scale < lowest) lowest = cv.scale;
    if (!ok) { bad++; wsprintfA(line, "RG CHECK bad fixture=%d %dx%d variant=%d scale=%d", f, cv.w, cv.h, k, cv.scale); rg_host_log(&H, line); }
  }
  {
    char line[64];
    wsprintfA(line, "RG CHECK %s lowest800=%d", bad ? "FAIL" : "ok", lowest);
    rg_host_log(&H, line);
  }
  DeleteDC(dc);
  return bad != 0;
}

/* 호스트처럼 250ms 마다 판정을 넘긴다 */
int rg_main(int argc, wchar_t **argv) {
  int level = 2, rise = 0, fall = 0, run_ms = 0, shown = 0, en = 0, code = 2, autosec = 0;
  const wchar_t *fix = L"normal";
  rg_verdict v;
  int32_t feat[RG_NFEAT];
  DWORD t0, last = 0;
  for (int i = 1; i < argc; i++) {
    if (is(argv[i], L"--check")) return check();
    if (i + 1 >= argc) return code;
    if (is(argv[i], L"--level")) level = number(argv[++i]);
    else if (is(argv[i], L"--rise")) rise = number(argv[++i]); /* 5초 뒤 이 단계로 */
    else if (is(argv[i], L"--fall")) fall = number(argv[++i]); /* 이 시간(ms) 뒤 0 단계. 호스트처럼 사건도 지운다 */
    else if (is(argv[i], L"--fixture")) fix = argv[++i];
    else if (is(argv[i], L"--lang")) en = is(argv[++i], L"en");
    else if (is(argv[i], L"--run-ms")) run_ms = number(argv[++i]);
    else if (is(argv[i], L"--auto")) autosec = number(argv[++i]); /* 자동 멈춤(초). 시험이라 범위를 따지지 않는다 */
    else return code;
  }
  if (!fixture(fix) || level > 3 || rise > 3) return code;
  H.cfg.lang_en = en;
  H.cfg.auto_stop_sec = autosec;
  memset(&v, 0, sizeof v); memset(feat, 0, sizeof feat);
  if (rg_mod_ui.init(&H)) return 1;
  for (t0 = GetTickCount(); run_ms == 0 || GetTickCount() - t0 < (DWORD)run_ms;) {
    MSG m;
    DWORD now = GetTickCount();
    if (now - last >= RG_EVAL_MS) {
      last = now;
      v.level = H.inc.level = rise && now - t0 >= 5000 ? rise : level;
      if (fall && now - t0 >= (DWORD)fall) { memset(&H.inc, 0, sizeof H.inc); v.level = 0; }
      rg_mod_ui.on_verdict(&H, &v, feat);
      rg_mod_ui.tick(&H, now);
      if (!shown++) rg_host_log(&H, "RG DEMO shown");
    }
    MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
  }
  rg_mod_ui.shutdown(&H);
  return 0;
}
