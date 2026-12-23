/* 모듈 하나만 떼어 시험하는 껍데기. agent/main 대신 링크한다(제품에는 들어가지 않는다).
   --site-key <64자리 16진수> --site <이름> --console <주소> --lan-port <n> --lan-dest <IPv4> --lan 1 --portable 1
   --levels <ms>:<단계>,<ms>:<단계>…  --run-ms <n>  --tick-skew <n>(틱을 n ms 밀어 오래 켠 PC 흉내)
   --tick-jump <ms>:<n>(시험 빌드 --with ticktest 만. ms 뒤에 틱을 n ms 건너뛰어 오래 잠들었다 깬 PC 흉내, "TICKJUMP" 를 한 번 찍는다)
   도는 시간과 --levels 는 원래 틱(GetTickCount)으로 잰다. 모듈에 주는 틱만 건너뛴다
   표준 출력: "EV <kind> <src> <flags> <aux> <pid>", "CAPS <n>", "SUS <n> <pid> <loc> <kbps> <이름>", "CMD <글>", 그 밖의 기록 줄 */
#include "rg_host.h"
#include "rg_event.h"

struct rg_host { rg_cfg cfg; rg_incident inc; int32_t feat[RG_NFEAT]; int quit, code, caps; HANDLE w[16]; rg_wait_cb cb[16]; void *ctx[16]; int nw; wchar_t cmd[5][260]; int ncmd; };
static rg_host H;

static void out(const char *s) { DWORD n; HANDLE o = GetStdHandle(STD_OUTPUT_HANDLE); WriteFile(o, s, (DWORD)lstrlenA(s), &n, NULL); WriteFile(o, "\n", 1, &n, NULL); }
static void outw(const char *tag, const wchar_t *w) { char b[900]; int n = wsprintfA(b, "%s ", tag); n += WideCharToMultiByte(CP_UTF8, 0, w, -1, b + n, 800, NULL, NULL); (void)n; out(b); }
static int hexv(wchar_t c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }
static int num(const wchar_t **p) { int v = 0; while (**p >= '0' && **p <= '9') v = v * 10 + (*(*p)++ - '0'); return v; }

const rg_cfg *rg_host_cfg(const rg_host *h) { return &h->cfg; }
const rg_incident *rg_host_incident(const rg_host *h) { return &h->inc; }
const int32_t *rg_host_feat(const rg_host *h) { return h->feat; }
void rg_host_push(rg_host *h, const uint8_t ev[48]) {
  rg_event e; char b[160]; (void)h;
  if (rg_event_check(ev) < 0) { out("EV invalid"); return; }
  rg_event_get(ev, &e);
  wsprintfA(b, "EV %d %d %d %d %u", (int)e.kind, (int)e.src, (int)e.flags, (int)e.aux, (unsigned)e.pid); out(b);
}
int rg_host_add_wait(rg_host *h, HANDLE w, rg_wait_cb cb, void *ctx) { if (h->nw >= 16) return -1; h->w[h->nw] = w; h->cb[h->nw] = cb; h->ctx[h->nw++] = ctx; return 0; }
void rg_host_set_suspects(rg_host *h, const rg_suspect *s, int n) {
  int i; h->inc.nsus = n;
  for (i = 0; i < n && i < RG_MAX_SUSPECTS; i++) { char b[80]; h->inc.sus[i] = s[i]; wsprintfA(b, "SUS %d %u %d %u", i, (unsigned)s[i].pid, s[i].loc, (unsigned)s[i].wr_kbps); outw(b, s[i].image); }
}
void rg_host_add_caps(rg_host *h, int32_t caps) { char b[40]; h->caps |= caps; wsprintfA(b, "CAPS %d", h->caps); out(b); }
void rg_host_set_lan(rg_host *h, int state) { char b[40]; if (h->inc.lan_sent != state) { wsprintfA(b, "LAN %d", state); out(b); } h->inc.lan_sent = state; }
void rg_host_log(rg_host *h, const char *l) { (void)h; out(l); }
int rg_host_path(const rg_host *h, int i, wchar_t o[MAX_PATH]) { (void)h; if (i > 1) return 0; lstrcpynW(o, i ? L"C:\\Users\\홍길동\\문서\\\"따옴표\".docx" : L"C:\\Users\\홍길동\\문서\\예산 🙂.xlsx", MAX_PATH); return 1; }
void rg_host_note_cmd(rg_host *h, const wchar_t *c) { outw("CMD", c); if (h->ncmd < 5) lstrcpynW(h->cmd[h->ncmd++], c, 260); }
int rg_host_cmd(const rg_host *h, int i, wchar_t o[260]) { if (i < 0 || i >= h->ncmd) return 0; lstrcpynW(o, h->cmd[i], 260); return 1; }
void rg_host_ack(rg_host *h) { (void)h; out("ACK"); }
void rg_host_clear(rg_host *h) { (void)h; out("CLEAR"); }
void rg_host_quit(rg_host *h, int code) { h->quit = 1; h->code = code; }

/* 의심 프로그램 둘과 명령줄 하나. 이미 모듈이 넣은 것이 있으면 그대로 둔다 */
static void mock_story(rg_host *h) {
  static const rg_suspect two[2] = {{4242, 35, 910, 3, L"홍길동 \"도구\".exe"}, {777, 86400, 12, 2, L"7z.exe"}};
  if (!h->inc.nsus) { h->inc.sus[0] = two[0]; h->inc.sus[1] = two[1]; h->inc.nsus = 2; }
  if (!h->ncmd) lstrcpynW(h->cmd[h->ncmd++], L"\"C:\\Users\\홍길동\\a b.exe\" /q 홍길동전.txt", 260);
}

int rg_main(int argc, wchar_t **argv) {
  int i; uint32_t t0, run = 5000, last = 0; const wchar_t *lv = L"";
#ifdef RG_WITH_TICKTEST
  uint32_t jat = 0, jby = 0; int jump = 0;
#endif
  rg_cfg *c = &H.cfg; c->lan_port = 47821; c->log_stdout = 1;
  for (i = 1; i + 1 < argc; i += 2) {
    const wchar_t *a = argv[i], *v = argv[i + 1];
    if (!lstrcmpW(a, L"--site-key")) { int k; for (k = 0; k < 32; k++) c->site_key[k] = (unsigned char)(hexv(v[2 * k]) * 16 + hexv(v[2 * k + 1])); c->have_site_key = 1; }
    else if (!lstrcmpW(a, L"--site")) lstrcpynW(c->site_name, v, 64);
    else if (!lstrcmpW(a, L"--console")) lstrcpynW(c->console, v, 64);
    else if (!lstrcmpW(a, L"--lan-dest")) lstrcpynW(c->lan_dest, v, 64);
    else if (!lstrcmpW(a, L"--lan-port")) c->lan_port = num(&v);
    else if (!lstrcmpW(a, L"--lan")) c->lan_enable = num(&v);
    else if (!lstrcmpW(a, L"--portable")) c->portable = num(&v);
    else if (!lstrcmpW(a, L"--levels")) lv = v;
    else if (!lstrcmpW(a, L"--run-ms")) run = (uint32_t)num(&v);
    else if (!lstrcmpW(a, L"--tick-skew")) { uint32_t s = 0; while (*v >= '0' && *v <= '9') s = s * 10u + (uint32_t)(*v++ - '0'); rg_tick_skew = s; }
#ifdef RG_WITH_TICKTEST
    else if (!lstrcmpW(a, L"--tick-jump")) { while (*v >= '0' && *v <= '9') jat = jat * 10u + (uint32_t)(*v++ - '0'); if (*v == ':') v++; while (*v >= '0' && *v <= '9') jby = jby * 10u + (uint32_t)(*v++ - '0'); jump = 1; }
#endif
  }
  t0 = GetTickCount();
#ifdef RG_WITH_TICKTEST
  if (jump) rg_ticktest_arm(jat, jby); /* t0 과 같은 기준: --levels 와 같은 ms 로 잰다 */
#endif
  for (i = 0; rg_modules[i]; i++) if (rg_modules[i]->init && rg_modules[i]->init(&H)) { char b[60]; wsprintfA(b, "INITFAIL %s", rg_modules[i]->name); out(b); }
  out("READY");
  while (!H.quit && GetTickCount() - t0 < run) {
    MSG m; DWORD r = MsgWaitForMultipleObjects((DWORD)H.nw, H.w, FALSE, 50, QS_ALLINPUT);
    if (r < (DWORD)H.nw) H.cb[r](&H, H.ctx[r]);
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
    if (rg_tick() - last < RG_EVAL_MS) continue;
    last = rg_tick();
#ifdef RG_WITH_TICKTEST
    if (jump == 1 && rg_ticktest_done()) { out("TICKJUMP"); jump = 2; }
#endif
    if (*lv && lv[0] >= '0') { const wchar_t *p = lv; int at = num(&p); if (GetTickCount() - t0 >= (uint32_t)at) { p++; H.inc.level = num(&p); if (!H.inc.id) { H.inc.id = 0x1A2B3C4Du; GetLocalTime(&H.inc.began); } H.inc.files_est = 37; H.inc.fam[0] = 50; H.inc.fam[3] = 30; H.feat[9] = 12; H.feat[36] = 33; mock_story(&H); lv = *p == ',' ? p + 1 : L""; { char b[40]; wsprintfA(b, "SETLEVEL %d", H.inc.level); out(b); } } }
    for (i = 0; rg_modules[i]; i++) {
      rg_verdict v; int k; memset(&v, 0, sizeof v); v.level = H.inc.level; v.total = v.level ? 80 : 0; v.strong = v.level ? 2 : 0; for (k = 0; k < 9; k++) v.fam[k] = H.inc.fam[k];
      if (rg_modules[i]->tick) rg_modules[i]->tick(&H, last);
      if (rg_modules[i]->on_verdict) rg_modules[i]->on_verdict(&H, &v, H.feat);
    }
  }
  for (i = 0; rg_modules[i]; i++) if (rg_modules[i]->shutdown) rg_modules[i]->shutdown(&H);
  out("END"); return H.code;
}
