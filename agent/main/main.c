#include "agent.h"
#include "rg_twin.h"
#include <psapi.h>
#include <powrprof.h>
#include <shlobj.h>
#include <wincrypt.h>
#include "rg_window.h"
#include "rg_entropy.h"
#include "rg_magic.h"
#include "rg_note.h"
#include "rg_tree.h"

static rg_host g_host RG_BSS;
static uint8_t g_mod_ok[16] RG_BSS;
static uint8_t post_copy[256][RG_EVENT_SIZE] RG_BSS;
static uint8_t eq_tmp[RG_EVQ_MAX][RG_EVENT_SIZE] RG_BSS;
static uint16_t eq_idx[RG_EVQ_MAX] RG_BSS;
static wchar_t exe_path[4096] RG_BSS;
static wchar_t exe_dir[4096] RG_BSS;
static wchar_t ini_path[MAX_PATH] RG_BSS;
static HANDLE g_mutex RG_BSS;
static int g_squat RG_BSS; /* 이름표는 있는데 그 주인이 에이전트가 아니다 */

static struct {
  int portable, log_stdout, record_only, dry_stop, no_canary;
  int resident, restarted;
  int selftest, version;
  int have_run_ms;
  uint32_t run_ms;
  int have_ini;
#ifdef RG_WITH_TICKTEST
  int have_jump;
  uint32_t jump_at, jump_by;
#endif
  wchar_t ini[MAX_PATH];
  wchar_t *roots[RG_MAX_ROOTS];
  int nroots;
} A;

static int starts_dash(const wchar_t *s) { return s[0] == L'-' && s[1] == L'-'; }

static void usage(void) {
  static const char u[] =
      "usage: rgagent --portable <folder> [folder...] [--log-stdout]\n"
      "               [--record-only] [--dry-stop] [--run-ms <ms>] [--ini <file>]\n"
      "               [--no-canary] [--resident] [--restarted] [--selftest] [--version]\n";
  rg_out_line(&g_host, u, 1);
}

static void parse_args(int argc, wchar_t **argv) {
  int i;
  memset(&A, 0, sizeof A);
  for (i = 1; i < argc; i++) {
    wchar_t *a = argv[i];
    if (rg_w_ieq(a, L"--portable")) {
      A.portable = 1;
      i++;
      while (i < argc && !starts_dash(argv[i])) {
        if (A.nroots < RG_MAX_ROOTS) A.roots[A.nroots++] = argv[i];
        i++;
      }
      i--;
    } else if (rg_w_ieq(a, L"--log-stdout")) A.log_stdout = 1;
    else if (rg_w_ieq(a, L"--record-only")) A.record_only = 1;
    else if (rg_w_ieq(a, L"--dry-stop")) A.dry_stop = 1;
    else if (rg_w_ieq(a, L"--no-canary")) A.no_canary = 1;
    else if (rg_w_ieq(a, L"--resident")) A.resident = 1;
    else if (rg_w_ieq(a, L"--restarted")) A.restarted = 1;
    else if (rg_w_ieq(a, L"--selftest")) A.selftest = 1;
    else if (rg_w_ieq(a, L"--version")) A.version = 1;
    else if (rg_w_ieq(a, L"--run-ms")) {
      int ok = 0;
      if (i + 1 >= argc) { usage(); ExitProcess(2); }
      A.run_ms = rg_parse_u32(argv[++i], &ok);
      if (!ok) { usage(); ExitProcess(2); }
      A.have_run_ms = 1;
#ifdef RG_WITH_TICKTEST
    } else if (rg_w_ieq(a, L"--tick-jump")) { /* 시험 빌드만: --tick-jump <ms 뒤> <건너뛸 ms> */
      int ok1 = 0, ok2 = 0;
      if (i + 2 >= argc) { usage(); ExitProcess(2); }
      A.jump_at = rg_parse_u32(argv[++i], &ok1);
      A.jump_by = rg_parse_u32(argv[++i], &ok2);
      if (!ok1 || !ok2) { usage(); ExitProcess(2); }
      A.have_jump = 1;
#endif
    } else if (rg_w_ieq(a, L"--ini")) {
      if (i + 1 >= argc) { usage(); ExitProcess(2); }
      A.have_ini = 1;
      rg_w_copy(A.ini, MAX_PATH, argv[++i]);
    } else {
      usage();
      ExitProcess(2);
    }
  }
  if (A.portable && A.nroots == 0) { usage(); ExitProcess(2); }
}

/* 파일을 두 번 눌러 실행한 경우: 내 문서와 바탕 화면을 감시한다 */
static void default_roots(void) {
  static const int where[2] = { CSIDL_PERSONAL, CSIDL_DESKTOPDIRECTORY };
  static wchar_t dir[2][MAX_PATH];
  int i;
  for (i = 0; i < 2; i++)
    if (SHGetFolderPathW(NULL, where[i], NULL, SHGFP_TYPE_CURRENT, dir[i]) == S_OK)
      A.roots[A.nroots++] = dir[i];
  A.portable = A.nroots > 0;
}

static void exe_paths(void) {
  DWORD n = GetModuleFileNameW(NULL, exe_path, 4096);
  int i;
  if (n == 0 || n >= 4096) { exe_path[0] = 0; exe_dir[0] = 0; return; }
  rg_w_copy(exe_dir, 4096, exe_path);
  for (i = (int)n - 1; i >= 0; i--) {
    if (exe_dir[i] == L'\\' || exe_dir[i] == L'/') { exe_dir[i] = 0; break; }
  }
}

static int is_elevated(void) {
  SID_IDENTIFIER_AUTHORITY auth = { SECURITY_NT_AUTHORITY };
  PSID admin = NULL;
  BOOL member = FALSE;
  if (AllocateAndInitializeSid(&auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                               DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin)) {
    if (!CheckTokenMembership(NULL, admin, &member)) member = FALSE;
    FreeSid(admin);
  }
  return member ? 1 : 0;
}

static void load_model(rg_host *h) {
  if (rg_model_len == 0) return;
  if (rg_tree_check(rg_model_blob, rg_model_len) != 0) {
    rg_host_log(h, "RG ERROR model");
    return;
  }
  h->model = rg_model_blob;
  h->model_size = rg_model_len;
  h->have_model = 1;
}

/* 알려진 예외: 사건을 첫 사건 시각과의 부호 있는 차이로 정렬한다(틱 기한 비교가 아니다).
   2^31 넘게 멈춘 앞뒤의 사건이 한 묶음에 섞이면 순서가 뒤바뀌고 특징이 한 번 더 초기화될 뿐이다(많아야 250ms 묶음 하나) */
void eq_flush(rg_host *h) {
  uint32_t n = h->evq_n;
  uint32_t i, j;
  uint32_t base;
  if (n == 0) return;
  for (i = 0; i < n; i++) eq_idx[i] = (uint16_t)i;
  base = (uint32_t)h->evq[0][0] | ((uint32_t)h->evq[0][1] << 8) |
         ((uint32_t)h->evq[0][2] << 16) | ((uint32_t)h->evq[0][3] << 24);
  for (i = 1; i < n; i++) {
    uint16_t key = eq_idx[i];
    int32_t kd = (int32_t)(((uint32_t)h->evq[key][0] | ((uint32_t)h->evq[key][1] << 8) |
                            ((uint32_t)h->evq[key][2] << 16) | ((uint32_t)h->evq[key][3] << 24)) - base);
    j = i;
    while (j > 0) {
      uint16_t prev = eq_idx[j - 1];
      uint32_t pt = (uint32_t)h->evq[prev][0] | ((uint32_t)h->evq[prev][1] << 8) |
                    ((uint32_t)h->evq[prev][2] << 16) | ((uint32_t)h->evq[prev][3] << 24);
      int32_t pd = (int32_t)(pt - base);
      if (pd <= kd) break;
      eq_idx[j] = prev;
      j--;
    }
    eq_idx[j] = key;
  }
  memcpy(eq_tmp, h->evq, (size_t)n * RG_EVENT_SIZE);
  for (i = 0; i < n; i++) {
    const uint8_t *raw = eq_tmp[eq_idx[i]];
    incident_on_event(h, raw);
    rg_feat_push(&h->feat, raw);
    h->events++;
  }
  h->evq_n = 0;
}

void eq_push(rg_host *h, const uint8_t ev[RG_EVENT_SIZE]) {
  if (h->evq_n >= RG_EVQ_MAX) eq_flush(h);
  if (h->evq_n >= RG_EVQ_MAX) { h->dropped++; return; }
  memcpy(h->evq[h->evq_n], ev, RG_EVENT_SIZE);
  h->evq_n++;
}

static void drain_posts(rg_host *h) {
  uint32_t n, i;
  int ov;
  EnterCriticalSection(&h->post_cs);
  n = h->post_tail - h->post_head;
  if (n > 256) n = 256;
  for (i = 0; i < n; i++) memcpy(post_copy[i], h->post_q[(h->post_head + i) & 255u], RG_EVENT_SIZE);
  h->post_head += n;
  ov = h->post_overflow;
  h->post_overflow = 0;
  LeaveCriticalSection(&h->post_cs);
  if (ov) emit_overflow(h, rg_tick());
  for (i = 0; i < n; i++) eq_push(h, post_copy[i]);
}

static void module_init_all(rg_host *h) {
  int i;
  for (i = 0; rg_modules[i] != NULL && i < 16; i++) {
    const rg_module *m = rg_modules[i];
    g_mod_ok[i] = 1;
    if (m->init && m->init(h) != 0) {
      char line[96];
      int p = 0;
      g_mod_ok[i] = 0;
      p = rg_app(line, p, "RG ERROR module ");
      p = rg_app(line, p, m->name ? m->name : "?");
      rg_out_line(h, line, 0);
    }
  }
}

static void module_shutdown_all(rg_host *h) {
  int i;
  for (i = 0; rg_modules[i] != NULL && i < 16; i++) {
    if (g_mod_ok[i] && rg_modules[i]->shutdown) rg_modules[i]->shutdown(h);
  }
}

static void do_tick(rg_host *h, uint32_t now) {
  int i;
  rd_tick(h, now);
  scan_slice(h, now);
  sampler_flush_due(h, now);
  canary_tick(h, now);
  drain_posts(h);
  if (!h->ready && scan_initial_done(h)) {
    h->ready = 1;
    h->nroots_open = rd_active_count(h);
    rg_out_ready(h, now);
    h->last_self = now;
  }
  eq_flush(h);
  rg_feat_set_ctx(&h->feat, h->susp_wr, h->susp_age, h->susp_loc,
                  (int32_t)(h->caps | 3u), h->elevated);
  rg_feat_vector(&h->feat, now, h->feat_vec);
  h->model_q16 = 0;
  if (h->have_model) {
    if (rg_tree_eval(h->model, h->model_size, h->feat_vec, RG_NFEAT, &h->model_q16) != 0) {
      h->have_model = 0;
      h->model_q16 = 0;
    }
  }
  rg_score_step(&h->score, now, h->feat_vec, h->have_model, h->model_q16, &h->verdict);
  if (h->verdict.level != h->inc.level) {
    incident_level(h, h->verdict.level, now);
    if (h->ready) rg_out_level(h, now);
  }
  incident_advice(h);
  if (h->ready) {
    for (i = 0; rg_modules[i] != NULL && i < 16; i++) {
      if (!g_mod_ok[i]) continue;
      if (rg_modules[i]->on_verdict) rg_modules[i]->on_verdict(h, &h->verdict, h->feat_vec);
      if (rg_modules[i]->tick) rg_modules[i]->tick(h, now);
    }
  }
  if (h->ready && now - h->last_self >= 60000u) {
    rg_out_self(h, now);
    h->last_self = now;
  }
}

static void pump_messages(rg_host *h) {
  MSG msg;
  while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
    if (msg.message == WM_QUIT) { h->quit = 1; h->quit_code = 0; }
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }
}

static void wait_once(rg_host *h, uint32_t now, uint32_t next_tick) {
  HANDLE hw[RG_WAIT_MAX];
  uint8_t kind[RG_WAIT_MAX];
  uint8_t idx[RG_WAIT_MAX];
  static uint32_t first_root;
  int n = 0, i;
  uint32_t remain = rg_tick_due_in(now, next_tick, RG_EVAL_MS) ? 0u : next_tick - now; /* 0 또는 1..250 */
  DWORD timeout;
  DWORD r;
  if (h->initial_pending > 0 && remain > 10u) remain = 10u;
  timeout = (DWORD)remain;
  first_root++;
  for (i = 0; i < h->nroots && n < RG_WAIT_MAX; i++) { /* 앞 번호만 계속 처리되지 않게 시작 자리를 돌린다 */
    int k = (int)((first_root + (uint32_t)i) % (uint32_t)h->nroots);
    if (!h->roots[k].active) continue;
    hw[n] = h->roots[k].ev;
    kind[n] = 0;
    idx[n] = (uint8_t)k;
    n++;
  }
  if (h->post_ev && n < RG_WAIT_MAX) { hw[n] = h->post_ev; kind[n] = 1; idx[n] = 0; n++; }
  for (i = 0; i < h->nwaits && n < RG_WAIT_MAX; i++) {
    hw[n] = h->waits[i].h;
    kind[n] = 2;
    idx[n] = (uint8_t)i;
    n++;
  }
  r = MsgWaitForMultipleObjectsEx((DWORD)n, hw, timeout, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
  if (r == WAIT_OBJECT_0 + (DWORD)n) {
    pump_messages(h);
  } else if (r < WAIT_OBJECT_0 + (DWORD)n) {
    int k = (int)(r - WAIT_OBJECT_0);
    if (kind[k] == 0) rd_service(h, idx[k]);
    else if (kind[k] == 1) drain_posts(h);
    else if (h->waits[idx[k]].cb) h->waits[idx[k]].cb(h, h->waits[idx[k]].ctx);
  } else if (r == WAIT_FAILED) {
    Sleep(10);
  }
  pump_messages(h); /* 파일 소식이 쏟아지는 동안에도 경고 창이 눌리게 */
}

static uint32_t crc32_selftest(const uint8_t *p, size_t n) {
  uint32_t c = 0xFFFFFFFFu;
  size_t i;
  int k;
  for (i = 0; i < n; i++) {
    c ^= p[i];
    for (k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
  }
  return c ^ 0xFFFFFFFFu;
}

static int selftest(void) {
  uint8_t buf[256];
  uint8_t head[8];
  uint64_t off[8];
  uint32_t len[8];
  rg_window w;
  rg_event e;
  uint8_t raw[RG_EVENT_SIZE];
  uint8_t tree[40];
  int32_t feat[RG_NFEAT];
  int32_t q = 0;
  uint32_t crc;
  int i;
  int bad = 0;
  for (i = 0; i < 256; i++) buf[i] = (uint8_t)i;
  if (rg_hash_path("a", 1) != 0xE40C292Cu) bad = 1;
  if (rg_hash_path("foobar", 6) != 0xBF9CF968u) bad = 2;
  if (rg_ext_lookup("docx", 4) != 2 || rg_ext_lookup("locked", 6) != 0) bad = 3;
  if (!rg_double_ext("a.docx.locked")) bad = 4;
  if (rg_entropy_q16(buf, 256) < 8u * 65536u - 64u) bad = 5;
  for (i = 0; i < 256; i++) buf[i] = 0;
  if (rg_entropy_q16(buf, 256) != 0) bad = 6;
  if (rg_sample_plan(100000, off, len) != 8 || off[0] != 0 || len[0] != 8192) bad = 7;
  head[0] = 0x50; head[1] = 0x4B; head[2] = 0x03; head[3] = 0x04;
  if (rg_ext_mismatch("a.docx", head, 4) != 0) bad = 8;
  head[0] = 1;
  if (rg_ext_mismatch("a.docx", head, 4) != 1) bad = 9;
  if (rg_note_score("readme.txt", (const uint8_t *)"your files are encrypted bitcoin", 32) < 60) bad = 10;
  rg_window_init(&w);
  rg_window_add(&w, 0xFFFFFFF0u, 5);
  if (rg_window_sum(&w, 0x10u, 60) != 5) bad = 11;
  memset(&e, 0, sizeof e);
  e.kind = RG_EV_CREATE; e.src = RG_SRC_RDCW; e.ent_head = RG_ENT_NONE; e.ent_max = RG_ENT_NONE;
  rg_event_put(raw, &e);
  if (rg_event_check(raw) != 0) bad = 12;
  memset(tree, 0, sizeof tree);
  memcpy(tree, "RGT1", 4);
  tree[4] = 1; tree[6] = RG_NFEAT; tree[8] = 1; tree[12] = 1;
  tree[24] = 0xFF; tree[25] = 0xFF;
  tree[32] = 123;
  crc = crc32_selftest(tree, 36);
  tree[36] = (uint8_t)crc; tree[37] = (uint8_t)(crc >> 8);
  tree[38] = (uint8_t)(crc >> 16); tree[39] = (uint8_t)(crc >> 24);
  if (rg_tree_check(tree, sizeof tree) != 0) bad = 13;
  for (i = 0; i < RG_NFEAT; i++) feat[i] = 0;
  if (rg_tree_eval(tree, sizeof tree, feat, RG_NFEAT, &q) != 0 || q != 123) bad = 14;
  if (bad) {
    char line[48];
    int p = 0;
    p = rg_app(line, p, "RG SELFTEST fail ");
    p = rg_app_u32(line, p, (uint32_t)bad);
    rg_out_line(&g_host, line, 1);
    return 1;
  }
  rg_out_line(&g_host, "RG SELFTEST ok", 1);
  return 0;
}

const rg_cfg *rg_host_cfg(const rg_host *h) { return &h->cfg; }
const rg_incident *rg_host_incident(const rg_host *h) { return &h->inc; }

void rg_host_push(rg_host *h, const uint8_t ev[RG_EVENT_SIZE]) {
  if (ev) eq_push(h, ev);
}

void rg_host_emit(rg_host *h, const uint8_t ev[RG_EVENT_SIZE]) {
  if (ev) eq_push(h, ev);
}

int rg_host_post(rg_host *h, const uint8_t ev[RG_EVENT_SIZE]) {
  uint32_t n;
  if (!ev) return -1;
  EnterCriticalSection(&h->post_cs);
  n = h->post_tail - h->post_head;
  if (n >= 256) {
    h->post_overflow = 1;
    h->dropped++;
    LeaveCriticalSection(&h->post_cs);
    return -1;
  }
  memcpy(h->post_q[h->post_tail & 255u], ev, RG_EVENT_SIZE);
  h->post_tail++;
  LeaveCriticalSection(&h->post_cs);
  if (h->post_ev) SetEvent(h->post_ev);
  return 0;
}

uint32_t rg_host_now_ms(rg_host *h) { (void)h; return rg_tick(); }

int rg_host_add_wait(rg_host *h, HANDLE w, rg_wait_cb cb, void *ctx) {
  if (!w || w == INVALID_HANDLE_VALUE) return -1;
  if (h->nwaits >= RG_MODULE_WAITS) return -1;
  if (h->nroots + 1 + h->nwaits >= RG_WAIT_MAX) return -1;
  h->waits[h->nwaits].h = w;
  h->waits[h->nwaits].cb = cb;
  h->waits[h->nwaits].ctx = ctx;
  h->nwaits++;
  return 0;
}

void rg_host_set_suspects(rg_host *h, const rg_suspect *s, int n) {
  int i;
  if (!s) n = 0;
  if (n < 0) n = 0;
  if (n > RG_MAX_SUSPECTS) n = RG_MAX_SUSPECTS;
  for (i = 0; i < n; i++) h->inc.sus[i] = s[i];
  h->inc.nsus = n;
  if (n > 0) {
    h->susp_wr = (int32_t)s[0].wr_kbps;
    h->susp_age = (int32_t)s[0].age_s;
    h->susp_loc = s[0].loc;
  } else {
    h->susp_wr = 0;
    h->susp_age = 86400; /* 모를 때의 값(C2 의 32번) */
    h->susp_loc = 0;
  }
}

void rg_host_add_caps(rg_host *h, int32_t caps) { h->caps |= (uint32_t)caps; }
void rg_host_set_lan(rg_host *h, int state) { h->inc.lan_sent = state; }

void rg_host_ack(rg_host *h) {
  rg_event e;
  uint8_t raw[RG_EVENT_SIZE];
  memset(&e, 0, sizeof e);
  e.t_ms = rg_tick();
  e.kind = RG_EV_USER_ACK;
  e.src = RG_SRC_SELF;
  e.ent_head = RG_ENT_NONE;
  e.ent_max = RG_ENT_NONE;
  e.seq = (uint16_t)h->seq++;
  rg_event_put(raw, &e);
  eq_push(h, raw);
}

void rg_host_clear(rg_host *h) {
  int old = h->inc.level;
  rg_score_clear(&h->score);
  memset(&h->verdict, 0, sizeof h->verdict);
  incident_clear(h);
  if (old != 0 && h->ready) rg_out_level(h, rg_tick());
}

void rg_host_quit(rg_host *h, int code) { h->quit = 1; h->quit_code = code; }

int rg_host_stop_action(rg_host *h, int dry) {
  const char *name;
  char line[64];
  int p = 0;
  if (h->cfg.no_poweroff || h->cfg.stop_action == 2 || h->inc.keep_on) {
    rg_out_line(h, "RG STOP none", 0);
    return -1;
  }
  name = h->cfg.stop_action == 1 ? "poweroff" : "hibernate";
  if (dry || h->cfg.dry_stop) {
    p = rg_app(line, p, "RG STOP dry ");
    p = rg_app(line, p, name);
    rg_out_line(h, line, 0);
    return 0;
  }
  p = rg_app(line, p, "RG STOP ");
  p = rg_app(line, p, name);
  rg_out_line(h, line, 0);
  if (h->cfg.stop_action == 1) ExitWindowsEx(EWX_POWEROFF | EWX_FORCE, 0);
  else SetSuspendState(TRUE, FALSE, FALSE);
  return 0;
}

/* 로그오프나 종료로 끝날 때도 휴대 실행이 놓은 미끼를 치운다 */
static LRESULT CALLBACK session_proc(HWND w, UINT m, WPARAM wp, LPARAM lp) {
  if (m == WM_ENDSESSION && wp) { canary_shutdown(&g_host); return 0; }
  return DefWindowProcW(w, m, wp, lp);
}

static void session_window(void) {
  WNDCLASSEXW c;
  memset(&c, 0, sizeof c);
  c.cbSize = sizeof c;
  c.lpfnWndProc = session_proc;
  c.hInstance = GetModuleHandleW(NULL);
  c.lpszClassName = L"RgSession";
  if (RegisterClassExW(&c)) CreateWindowExW(0, c.lpszClassName, L"", WS_POPUP, 0, 0, 0, 0, NULL, NULL, c.hInstance, NULL);
}

/* 이 세션을 맡은 다른 에이전트가 없으면 1 */
static int resident_lock(int how) {
  DWORD sess = 0;
  wchar_t name[80];
  if (!ProcessIdToSessionId(GetCurrentProcessId(), &sess)) sess = 0;
  wsprintfW(name, L"Global\\RansomeAgent-%u", (unsigned)sess);
  g_mutex = CreateMutexW(NULL, FALSE, name);
  if (g_mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
    CloseHandle(g_mutex);
    g_mutex = NULL;
    if (rg_twin_running(sess, how)) return 0;
    g_squat = 1;
  }
  return 1;
}

static void add_fixed_roots(rg_host *h) {
  DWORD mask = GetLogicalDrives();
  int i;
  for (i = 0; i < 26 && h->cfg.nroots < RG_MAX_ROOTS; i++) {
    wchar_t drv[4];
    if (!(mask & (1u << i))) continue;
    drv[0] = (wchar_t)(L'A' + i); drv[1] = L':'; drv[2] = L'\\'; drv[3] = 0;
    if (GetDriveTypeW(drv) != DRIVE_FIXED) continue;
    rg_w_copy(h->cfg.roots[h->cfg.nroots], MAX_PATH, drv);
    h->cfg.nroots++;
  }
}

int rg_main(int argc, wchar_t **argv) {
  rg_host *h = &g_host;
  uint32_t launch_tick = GetTickCount();
  uint32_t start, next_tick;
  int i;
  int rc = 0;
  rg_log_init(h);
#ifdef RG_WITH_SVC
  { int c = 0; if (rg_svc_cli(argc, argv, &c)) return c; }
#endif
#ifdef RG_WITH_CHECK
  { int c = 0; if (rg_check_cli(argc, argv, &c)) return c; }
#endif
  parse_args(argc, argv);
  if (A.version) { rg_out_line(h, "RG VERSION 0.1.0.0", 1); return 0; }
  if (A.selftest) return selftest();
  if (A.resident && !resident_lock(RG_TWIN_SAME_FILE)) return 0;
  if (!A.resident) {
    int alone = resident_lock(RG_TWIN_SAME_NAME);
    if (argc <= 1 && !alone) return 0; /* 상주 에이전트가 이미 이 화면을 맡고 있다 */
    if (g_mutex) CloseHandle(g_mutex);  /* 나중에 설치해도 상주 에이전트가 뜰 수 있게 바로 놓는다 */
    g_mutex = NULL;
    h->adopt_decoys = !rg_twin_running(0, RG_TWIN_ANYWHERE); /* 휴대 실행은 이름표를 쥐지 않으므로 프로세스로 본다 */
    if (argc <= 1) default_roots();
  }

  cfg_defaults(h);
  h->cfg.log_stdout = A.log_stdout;
  exe_paths();
  if (A.have_ini) {
    rg_w_copy(ini_path, MAX_PATH, A.ini);
    cfg_load(h, ini_path);
  } else if (exe_dir[0] && rg_w_join(ini_path, MAX_PATH, exe_dir, L"rg.ini")) {
    cfg_load(h, ini_path);
  }
  if (A.portable) {
    h->cfg.portable = 1;
    h->cfg.nroots = A.nroots;
    for (i = 0; i < A.nroots; i++) rg_w_copy(h->cfg.roots[i], MAX_PATH, A.roots[i]);
  }
  if (A.log_stdout) h->cfg.log_stdout = 1;
  if (A.record_only) h->cfg.record_only = 1;
  if (A.dry_stop) h->cfg.dry_stop = 1;
  if (A.no_canary) h->cfg.canary = 0;
  if (A.resident) {
    h->cfg.resident = 1;
    if (h->cfg.nroots == 0) {
      add_fixed_roots(h);
      if (SHGetFolderPathW(NULL, CSIDL_PERSONAL, NULL, SHGFP_TYPE_CURRENT, h->docs) != S_OK) h->docs[0] = 0;
    }
  }
  if (A.restarted) h->cfg.restarted = 1;
  if (h->cfg.nroots == 0) {
    rg_out_line(h, "RG ERROR no-roots", 1);
    return 3;
  }
  h->nroots = h->cfg.nroots;
  cfg_build_exclusions(h);
  rg_feat_init(&h->feat);
  rg_score_init(&h->score);
  sampler_init(h);
  scan_init(h);
  incident_init(h);
  h->caps = 0;
  h->susp_age = 86400;
  h->elevated = is_elevated();
  InitializeCriticalSection(&h->post_cs);
  h->post_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
  if (h->post_ev) h->handle_count++;
  load_model(h);

  for (i = 0; i < h->nroots; i++) {
    const wchar_t *rp = h->cfg.roots[i];
    if (A.portable) rp = A.roots[i];
    if (rd_open_root(h, i, rp) != 0) {
      h->roots[i].retry_at = rg_tick_after(rg_tick(), 30000u);
    }
  }
  h->nroots_open = rd_active_count(h);
  if (h->nroots_open == 0) {
    rg_out_line(h, "RG ERROR no-roots", 1);
    return 3;
  }
  for (i = 0; i < h->nroots; i++) {
    if (!h->roots[i].active) continue;
    rg_w_copy(h->cfg.roots[i], MAX_PATH, h->roots[i].path);
    canary_place_root(h, i);
    rd_watch_start(h, i);
  }
  if (rd_active_count(h) == 0) {
    rg_out_line(h, "RG ERROR no-roots", 1);
    canary_shutdown(h);
    return 3;
  }
  session_window();
  if (A.restarted || g_squat) {
    rg_event e;
    uint8_t raw[RG_EVENT_SIZE];
    memset(&e, 0, sizeof e);
    e.t_ms = rg_tick();
    e.kind = RG_EV_SELF_TAMPER;
    e.src = RG_SRC_SELF;
    e.ent_head = RG_ENT_NONE;
    e.ent_max = RG_ENT_NONE;
    e.seq = (uint16_t)h->seq++;
    rg_event_put(raw, &e);
    eq_push(h, raw);
  }
  module_init_all(h);
  scan_queue_initial(h);
  {
    uint32_t t0 = rg_tick();
    while (!scan_initial_done(h) && rg_tick() - t0 < 100u) scan_slice(h, rg_tick());
  }
  h->ready = 1;
  h->nroots_open = rd_active_count(h);
  rg_out_ready(h, rg_tick());
#ifdef RG_WITH_TICKTEST
  if (A.have_jump) rg_ticktest_arm(A.jump_at, A.jump_by);
#endif

  start = rg_tick();
  h->start_tick = start;
  h->last_self = start;
  h->canary_next_ms = rg_tick_after(start, 30000u);
  next_tick = start;
  while (!h->quit) {
    uint32_t now = rg_tick();
    if (A.have_run_ms && GetTickCount() - launch_tick >= A.run_ms) break;
    wait_once(h, now, next_tick);
    now = rg_tick();
    if (A.have_run_ms && GetTickCount() - launch_tick >= A.run_ms) break;
#ifdef RG_WITH_TICKTEST
    if (A.have_jump == 1 && rg_ticktest_done()) { rg_out_line(h, "RG TEST tick-jump", 1); A.have_jump = 2; } /* do_tick 밖: 문이 막혀도 찍힌다 */
#endif
    if (h->initial_pending > 0 && !rg_tick_due_in(now, next_tick, RG_EVAL_MS)) scan_slice(h, now);
    if (rg_tick_due_in(now, next_tick, RG_EVAL_MS)) { /* 오래 멈췄다 깨어나도 250ms 안에 다시 돈다 */
      do_tick(h, now);
      next_tick = now + RG_EVAL_MS;
    }
  }
  rc = h->quit_code;
  rg_out_self(h, rg_tick());
  module_shutdown_all(h);
  for (i = 0; i < h->nroots; i++) {
    if (h->roots[i].active) rd_close_root(h, i, 0);
  }
  canary_shutdown(h);
  if (h->files) VirtualFree(h->files, 0, MEM_RELEASE);
  for (i = 0; i < h->nroots; i++) {
    if (h->roots[i].path) VirtualFree(h->roots[i].path, 0, MEM_RELEASE);
  }
  if (h->post_ev) { CloseHandle(h->post_ev); h->handle_count--; }
  DeleteCriticalSection(&h->post_cs);
  if (g_mutex) CloseHandle(g_mutex);
  return rc;
}