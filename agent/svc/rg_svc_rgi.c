/* 사건 기록 RGI1: 파일로 남기고 콘솔로 보낸다. 주 반복문을 막지 않는다. */
#include <winsock2.h>
#include <windows.h>
#include "rg_svc.h"
#include "rg_host.h"
#include "rg_sha256.h"
#include "../../contracts/pubkey.h"

#define RG_RGI_BODY_CAP 65536
#define RG_RGI_MAX_PATHS 20
#define RG_RGI_MAX_CMDS 5
#define RG_RGI_MAX_TL 50

typedef struct {
  uint32_t dt;
  int level;
} rgi_tl;

typedef struct {
  int inited;
  int portable;
  int have_console;
  int wsa_ok;
  uint8_t key[32];
  uint32_t ip;
  uint16_t port;
  char console[80];
  wchar_t user[128];
  wchar_t host[64];
  uint8_t os_code;
  uint8_t agent_id[8];
  int test_flag;
  uint32_t incident_id;
  int last_level;
  uint64_t wall_ms;
  uint32_t began_tick;
  rgi_tl tl[RG_RGI_MAX_TL];
  int ntl;
  int32_t feat[RG_NFEAT];
  int32_t fam[9];
  int32_t total;
  uint32_t files_est;
  int nsus;
  rg_suspect sus[RG_MAX_SUSPECTS];
  int dirty;
  int recording;
  int want_file;
  int want_post;
  uint32_t last_file_ms;
  uint32_t last_post_ms;
  SOCKET sock;
  int http_state;
  uint32_t http_start;
  char head[512];
  int head_len;
  int head_off;
  int body_off;
  int retries;
  uint32_t next_try;
  int backoff; /* next_try 가 유효할 때만 1. 0 을 '지금'으로 쓰면 켠 지 24.8일이 넘은 PC 에서 틱이 2^31 을 넘어 영영 기다린다 */
  int pending;
  char resp[80];
  int resp_len;
  uint32_t http_begin;
  HANDLE worker;
  int file_pending;
  char *body;
  int body_len;
  char *file_body;
  int file_len;
} rgi_state;

static rgi_state S;

typedef struct { char *p; int n; int cap; int over; } jb;

static void jb_init(jb *b, char *p, int cap)
{
  b->p = p; b->n = 0; b->cap = cap; b->over = 0;
}

static void jb_c(jb *b, char c)
{
  if (b->n + 1 < b->cap) b->p[b->n++] = c;
  else b->over = 1;
}

static void jb_s(jb *b, const char *s)
{
  while (*s) jb_c(b, *s++);
}

static void jb_u64(jb *b, uint64_t v)
{
  char t[24];
  int n = 0;
  do { t[n++] = (char)('0' + (int)(v % 10u)); v /= 10u; } while (v);
  while (n > 0) jb_c(b, t[--n]);
}

static void jb_i64(jb *b, int64_t v)
{
  if (v < 0) { jb_c(b, '-'); jb_u64(b, (uint64_t)(-(v + 1)) + 1u); }
  else jb_u64(b, (uint64_t)v);
}

static void jb_hexn(jb *b, const uint8_t *p, int n)
{
  static const char hx[] = "0123456789abcdef";
  int i;
  for (i = 0; i < n; i++) {
    jb_c(b, hx[p[i] >> 4]);
    jb_c(b, hx[p[i] & 15u]);
  }
}

static void jb_hex32(jb *b, uint32_t v)
{
  uint8_t p[4];
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
  jb_hexn(b, p, 4);
}

static void jb_json_w(jb *b, const wchar_t *w)
{
  static const char hx[] = "0123456789abcdef";
  jb_c(b, '"');
  while (*w) {
    uint32_t cp = (uint32_t)(uint16_t)*w++;
    if (cp >= 0xD800u && cp <= 0xDBFFu) {
      if (*w >= 0xDC00 && *w <= 0xDFFF) {
        cp = 0x10000u + ((cp - 0xD800u) << 10) + ((uint32_t)(uint16_t)*w - 0xDC00u);
        w++;
      } else cp = 0xFFFDu;
    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) cp = 0xFFFDu;
    if (cp == '"' || cp == '\\') { jb_c(b, '\\'); jb_c(b, (char)cp); }
    else if (cp < 0x20u) {
      jb_c(b, '\\'); jb_c(b, 'u'); jb_c(b, '0'); jb_c(b, '0');
      jb_c(b, hx[(cp >> 4) & 15u]); jb_c(b, hx[cp & 15u]);
    } else if (cp < 0x80u) jb_c(b, (char)cp);
    else if (cp < 0x800u) {
      jb_c(b, (char)(0xC0u | (cp >> 6)));
      jb_c(b, (char)(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
      jb_c(b, (char)(0xE0u | (cp >> 12)));
      jb_c(b, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
      jb_c(b, (char)(0x80u | (cp & 0x3Fu)));
    } else {
      jb_c(b, (char)(0xF0u | (cp >> 18)));
      jb_c(b, (char)(0x80u | ((cp >> 12) & 0x3Fu)));
      jb_c(b, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
      jb_c(b, (char)(0x80u | (cp & 0x3Fu)));
    }
  }
  jb_c(b, '"');
}

static int word_char(wchar_t c)
{
  if (c >= 0x80) return 1;
  if (c >= L'0' && c <= L'9') return 1;
  if (c >= L'A' && c <= L'Z') return 1;
  if (c >= L'a' && c <= L'z') return 1;
  return 0;
}

static int prefix_ci(const wchar_t *s, const wchar_t *lit)
{
  while (*lit) {
    wchar_t a = *s++, b = *lit++;
    if (a >= L'A' && a <= L'Z') a = (wchar_t)(a - L'A' + L'a');
    if (b >= L'A' && b <= L'Z') b = (wchar_t)(b - L'A' + L'a');
    if (a != b) return 0;
  }
  return 1;
}

static void anonymize(const wchar_t *in, wchar_t *out, int cap)
{
  wchar_t tmp[1024];
  int i = 0, o = 0, ulen;
  while (in[i] && o + 4 < 1024) {
    int plen = 0;
    if (i > 0 && in[i] == L':') {
      if (prefix_ci(in + i, L":\\Users\\")) plen = 8;
      else if (prefix_ci(in + i, L":\\Documents and Settings\\")) plen = 25;
    }
    if (plen) {
      int k;
      for (k = 0; k < plen && o + 4 < 1024; k++) tmp[o++] = in[i + k];
      i += plen;
      while (in[i] && in[i] != L'\\' && in[i] != L'/') i++;
      tmp[o++] = L'%'; tmp[o++] = L'U'; tmp[o++] = L'%';
    } else tmp[o++] = in[i++];
  }
  tmp[o] = 0;
  ulen = lstrlenW(S.user);
  i = 0; o = 0;
  while (tmp[i] && o + 4 < cap) {
    if (i >= 2 && tmp[i - 1] == L'\\' && tmp[i - 2] == L':') {
      int skip = 0, k;
      if (prefix_ci(tmp + i, L"Users\\")) skip = 6;
      else if (prefix_ci(tmp + i, L"Documents and Settings\\")) skip = 23;
      if (skip) {
        for (k = 0; k < skip && tmp[i]; k++) out[o++] = tmp[i++];
        continue;
      }
    }
    if (ulen >= 2 && prefix_ci(tmp + i, S.user) &&
        (i == 0 || !word_char(tmp[i - 1])) && !word_char(tmp[i + ulen])) {
      out[o++] = L'%'; out[o++] = L'U'; out[o++] = L'%';
      i += ulen;
    } else out[o++] = tmp[i++];
  }
  out[o] = 0;
}

static uint8_t get_os_code(void)
{
  OSVERSIONINFOW v;
  v.dwOSVersionInfoSize = sizeof(v);
  if (!GetVersionExW(&v)) return 0;
  if (v.dwMajorVersion == 5u && v.dwMinorVersion >= 1u) return 51;
  if (v.dwMajorVersion == 6u && v.dwMinorVersion == 0u) return 60;
  if (v.dwMajorVersion == 6u && v.dwMinorVersion == 1u) return 61;
  if (v.dwMajorVersion == 6u && v.dwMinorVersion == 2u) return 62;
  if (v.dwMajorVersion == 6u && v.dwMinorVersion == 3u) return 63;
  if (v.dwMajorVersion == 10u) return 100;
  return 0;
}

static int read_guid_view(REGSAM view, char *out, int cap)
{
  HKEY key;
  LONG r;
  DWORD type = 0, cb;
  wchar_t buf[128];
  r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0,
                    KEY_QUERY_VALUE | view, &key);
  if (r != ERROR_SUCCESS) return 0;
  cb = (DWORD)sizeof(buf) - (DWORD)sizeof(wchar_t);
  r = RegQueryValueExW(key, L"MachineGuid", NULL, &type, (LPBYTE)buf, &cb);
  RegCloseKey(key);
  if (r != ERROR_SUCCESS || type != REG_SZ || cb < sizeof(wchar_t)) return 0;
  buf[127] = 0;
  if (!buf[0]) return 0;
  return rg_u_w2u(buf, out, cap) > 0;
}

static void make_agent_id(const rg_cfg *cfg)
{
  char site[260];
  char guid[260];
  uint8_t buf[264];
  uint8_t digest[32];
  uint32_t site_id;
  size_t n, i;
  int sn = rg_u_w2u(cfg->site_name, site, sizeof(site));
  site_id = rg_crc32((const uint8_t *)site, (size_t)sn);
  if (!read_guid_view(KEY_WOW64_64KEY, guid, sizeof(guid)) &&
      !read_guid_view(0, guid, sizeof(guid))) {
    wchar_t name[64];
    DWORD nn = 64;
    if (!GetComputerNameW(name, &nn)) name[0] = 0;
    rg_u_w2u(name, guid, sizeof(guid));
  }
  n = 0;
  while (guid[n] && n < sizeof(buf) - 4u) { buf[n] = (uint8_t)guid[n]; n++; }
  buf[n] = (uint8_t)site_id;
  buf[n + 1] = (uint8_t)(site_id >> 8);
  buf[n + 2] = (uint8_t)(site_id >> 16);
  buf[n + 3] = (uint8_t)(site_id >> 24);
  {
    rg_sha256 s;
    rg_sha256_init(&s);
    rg_sha256_update(&s, buf, n + 4u);
    rg_sha256_final(&s, digest);
  }
  for (i = 0; i < 8; i++) S.agent_id[i] = digest[i];
}

static int parse_console(const char *s)
{
  char tmp[80];
  char *colon = NULL;
  int i, port = 0;
  uint32_t ip;
  for (i = 0; i < (int)sizeof(tmp) - 1 && s[i]; i++) {
    tmp[i] = s[i];
    if (s[i] == ':') colon = tmp + i;
  }
  tmp[i] = 0;
  if (!colon) return 0;
  *colon = 0;
  for (i = 1; colon[i] >= '0' && colon[i] <= '9'; i++) port = port * 10 + (colon[i] - '0');
  if (i == 1 || port <= 0 || port > 65535) return 0;
  ip = (uint32_t)inet_addr(tmp);
  if (ip == INADDR_NONE) return 0;
  S.ip = ip;
  S.port = htons((uint16_t)port);
  return 1;
}

static int build_body(rg_host *h, char *buf, int cap, int *len)
{
  jb b;
  int i;
  wchar_t path[MAX_PATH];
  wchar_t cmd[260];
  wchar_t anon[1024];
  if (!buf) return 0;
  jb_init(&b, buf, cap);
  jb_s(&b, "{\"schema\":\"RGI1\",\"incident_id\":\"");
  jb_hex32(&b, S.incident_id);
  jb_s(&b, "\",\"agent_id\":\"");
  jb_hexn(&b, S.agent_id, 8);
  jb_s(&b, "\",\"host\":");
  jb_json_w(&b, S.host);
  jb_s(&b, ",\"os_code\":");
  jb_u64(&b, S.os_code);
  jb_s(&b, ",\"wall\":");
  jb_u64(&b, S.wall_ms);
  jb_s(&b, ",\"level\":");
  jb_u64(&b, (uint64_t)(unsigned)S.last_level);
  jb_s(&b, ",\"total\":");
  jb_i64(&b, S.total);
  jb_s(&b, ",\"fam\":[");
  for (i = 0; i < 9; i++) { if (i) jb_c(&b, ','); jb_i64(&b, S.fam[i]); }
  jb_s(&b, "],\"feat\":[");
  for (i = 0; i < RG_NFEAT; i++) { if (i) jb_c(&b, ','); jb_i64(&b, S.feat[i]); }
  jb_s(&b, "],\"timeline\":[");
  for (i = 0; i < S.ntl; i++) {
    if (i) jb_c(&b, ',');
    jb_s(&b, "{\"dt_ms\":");
    jb_u64(&b, S.tl[i].dt);
    jb_s(&b, ",\"level\":");
    jb_u64(&b, (uint64_t)(unsigned)S.tl[i].level);
    jb_c(&b, '}');
  }
  jb_s(&b, "],\"paths\":[");
  for (i = 0; i < RG_RGI_MAX_PATHS; i++) {
    if (!rg_host_path(h, i, path)) break;
    anonymize(path, anon, 1024);
    if (i) jb_c(&b, ',');
    jb_json_w(&b, anon);
  }
  jb_s(&b, "],\"suspects\":[");
  for (i = 0; i < S.nsus && i < RG_MAX_SUSPECTS; i++) {
    if (i) jb_c(&b, ',');
    anonymize(S.sus[i].image, anon, 1024);
    jb_s(&b, "{\"image\":");
    jb_json_w(&b, anon);
    jb_s(&b, ",\"pid\":");
    jb_u64(&b, S.sus[i].pid);
    jb_s(&b, ",\"age_s\":");
    jb_u64(&b, S.sus[i].age_s);
    jb_s(&b, ",\"wr_kbps\":");
    jb_u64(&b, S.sus[i].wr_kbps);
    jb_s(&b, ",\"loc\":");
    jb_i64(&b, S.sus[i].loc);
    jb_c(&b, '}');
  }
  jb_s(&b, "],\"cmds\":[");
  {
    int n = 0;
    for (i = 0; i < RG_RGI_MAX_CMDS; i++) {
      if (!rg_host_cmd(h, i, cmd)) break;
      anonymize(cmd, anon, 1024);
      if (n++) jb_c(&b, ',');
      jb_json_w(&b, anon);
    }
  }
  jb_s(&b, "],\"caps\":");
  jb_i64(&b, S.feat[36]);
  jb_s(&b, ",\"test_flag\":");
  jb_u64(&b, (uint64_t)(unsigned)S.test_flag);
  jb_c(&b, '}');
  if (b.over) return 0;
  *len = b.n;
  return 1;
}

static void catw(wchar_t *d, const wchar_t *s, int cap)
{
  int n = lstrlenW(d), i = 0;
  while (s[i] && n + 1 < cap) d[n++] = s[i++];
  d[n] = 0;
}

static int ft_older(const FILETIME *a, const FILETIME *b)
{
  if (a->dwHighDateTime != b->dwHighDateTime)
    return a->dwHighDateTime < b->dwHighDateTime;
  return a->dwLowDateTime < b->dwLowDateTime;
}

static void prune_incidents(const wchar_t *dir)
{
  for (;;) {
    WIN32_FIND_DATAW fd;
    WIN32_FIND_DATAW oldest;
    HANDLE f;
    wchar_t pat[MAX_PATH];
    int count = 0, have = 0;
    if (!rg_u_join(pat, MAX_PATH, dir, L"*.json")) return;
    f = FindFirstFileW(pat, &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
      if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
      count++;
      if (!have || ft_older(&fd.ftLastWriteTime, &oldest.ftLastWriteTime)) {
        oldest = fd;
        have = 1;
      }
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    if (count <= 200 || !have) return;
    if (!rg_u_join(pat, MAX_PATH, dir, oldest.cFileName)) return;
    if (!DeleteFileW(pat)) return;
  }
}

typedef struct {
  wchar_t dir[MAX_PATH];
  uint32_t id;
  char *data;
  int len;
} write_job;

static int dir_safe(const wchar_t *dir)
{
  DWORD a = GetFileAttributesW(dir);
  if (a == INVALID_FILE_ATTRIBUTES) return 0;
  if (a & FILE_ATTRIBUTE_REPARSE_POINT) return 0;
  if (!(a & FILE_ATTRIBUTE_DIRECTORY)) return 0;
  return 1;
}

static int dir_safe_tree(const wchar_t *dir)
{
  wchar_t parent[MAX_PATH];
  wchar_t *p, *last = NULL;
  int i;
  if (!dir_safe(dir)) return 0;
  for (i = 0; i < MAX_PATH - 1 && dir[i]; i++) parent[i] = dir[i];
  parent[i] = 0;
  for (p = parent; *p; p++) if (*p == L'\\') last = p;
  if (!last) return 0;
  *last = 0;
  return dir_safe(parent);
}

static int write_report_file(const wchar_t *dir, uint32_t id, const char *data, int len)
{
  wchar_t path[MAX_PATH];
  wchar_t tmp[MAX_PATH];
  wchar_t idw[16];
  wchar_t tick[16];
  HANDLE f;
  DWORD written = 0;
  int ok = 0;
  if (!dir_safe_tree(dir)) return 0;
  rg_u_hex8(idw, id);
  if (!rg_u_join(path, MAX_PATH, dir, idw)) return 0;
  catw(path, L".json", MAX_PATH);
  if (!rg_u_join(tmp, MAX_PATH, dir, L"rgi")) return 0;
  catw(tmp, idw, MAX_PATH);
  rg_u_hex8(tick, (uint32_t)GetTickCount());
  catw(tmp, tick, MAX_PATH);
  catw(tmp, L".tmp", MAX_PATH);
  f = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (f == INVALID_HANDLE_VALUE) return 0;
  ok = WriteFile(f, data, (DWORD)len, &written, NULL) && written == (DWORD)len;
  if (ok) FlushFileBuffers(f);
  CloseHandle(f);
  if (!ok) { DeleteFileW(tmp); return 0; }
  if (!MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    DeleteFileW(tmp);
    return 0;
  }
  prune_incidents(dir);
  return 1;
}

static DWORD WINAPI write_worker(LPVOID arg)
{
  write_job *j = (write_job *)arg;
  int attempt;
  for (attempt = 0; attempt < 4; attempt++) {
    if (attempt) Sleep(2000);
    if (write_report_file(j->dir, j->id, j->data, j->len)) break;
  }
  VirtualFree(j->data, 0, MEM_RELEASE);
  VirtualFree(j, 0, MEM_RELEASE);
  return 0;
}

static void start_write_worker(rg_host *h)
{
  write_job *j;
  wchar_t dir[MAX_PATH];
  int i;
  if (S.worker || !S.file_pending) return;
  if (S.portable) { S.file_pending = 0; return; }
  if (!rg_u_incidents_dir(dir, MAX_PATH) || !dir_safe_tree(dir)) { S.file_pending = 0; return; }
  if (!build_body(h, S.file_body, RG_RGI_BODY_CAP, &S.file_len) || S.file_len <= 0) {
    S.file_pending = 0;
    return;
  }
  j = (write_job *)VirtualAlloc(NULL, sizeof(write_job), MEM_RESERVE | MEM_COMMIT,
                                PAGE_READWRITE);
  if (!j) { S.file_pending = 0; return; }
  j->data = (char *)VirtualAlloc(NULL, (SIZE_T)S.file_len, MEM_RESERVE | MEM_COMMIT,
                                 PAGE_READWRITE);
  if (!j->data) {
    VirtualFree(j, 0, MEM_RELEASE);
    S.file_pending = 0;
    return;
  }
  for (i = 0; i < MAX_PATH; i++) j->dir[i] = dir[i];
  j->id = S.incident_id;
  j->len = S.file_len;
  for (i = 0; i < S.file_len; i++) j->data[i] = S.file_body[i];
  S.worker = CreateThread(NULL, 0, write_worker, j, 0, NULL);
  if (!S.worker) {
    VirtualFree(j->data, 0, MEM_RELEASE);
    VirtualFree(j, 0, MEM_RELEASE);
    S.file_pending = 0;
    return;
  }
  S.file_pending = 0;
}

static void build_head(void)
{
  jb b;
  uint8_t mac[32];
  jb_init(&b, S.head, sizeof(S.head));
  jb_s(&b, "POST /api/incidents HTTP/1.1\r\nHost: ");
  jb_s(&b, S.console);
  jb_s(&b, "\r\nContent-Type: application/json\r\nContent-Length: ");
  jb_u64(&b, (uint64_t)(unsigned)S.body_len);
  jb_s(&b, "\r\nX-RG-MAC: ");
  rg_hmac_sha256(S.key, 32, (const uint8_t *)S.body, (size_t)S.body_len, mac);
  jb_hexn(&b, mac, 32);
  jb_s(&b, "\r\nConnection: close\r\n\r\n");
  S.head_len = b.over ? 0 : b.n;
}

static void http_close(void)
{
  if (S.sock != INVALID_SOCKET) closesocket(S.sock);
  S.sock = INVALID_SOCKET;
  S.http_state = 0;
}

static void http_fail(uint32_t now, int retry)
{
  http_close();
  if (retry && S.retries < 3) {
    S.retries++;
    S.next_try = rg_tick_after(now, 1000u << (S.retries - 1));
    S.backoff = 1;
    S.pending = 1;
  } else {
    S.retries = 0;
    S.backoff = 0;
    S.pending = 0;
  }
}

static void http_done(uint32_t now)
{
  http_close();
  S.retries = 0;
  S.backoff = 0;
  S.last_post_ms = now;
}

static int status_code(const char *s, int n)
{
  int i = 5, code;
  if (n < 12) return -1;
  if (s[0] != 'H' || s[1] != 'T' || s[2] != 'T' || s[3] != 'P' || s[4] != '/') return -1;
  while (i < n && s[i] != ' ') i++;
  if (i + 4 > n || s[i] != ' ') return -1;
  i++;
  if (i + 3 > n) return -1;
  if (s[i] < '0' || s[i] > '9' || s[i + 1] < '0' || s[i + 1] > '9' ||
      s[i + 2] < '0' || s[i + 2] > '9') return -1;
  code = (s[i] - '0') * 100 + (s[i + 1] - '0') * 10 + (s[i + 2] - '0');
  return code;
}

static void start_http(rg_host *h, uint32_t now)
{
  struct sockaddr_in to;
  u_long nb = 1;
  int r;
  if (!S.have_console || S.sock != INVALID_SOCKET) return;
  if (S.backoff && !rg_tick_due(now, S.next_try)) return;
  S.backoff = 0;
  if (!build_body(h, S.body, RG_RGI_BODY_CAP, &S.body_len)) { S.pending = 0; return; }
  build_head();
  if (S.head_len == 0) { S.pending = 0; return; }
  S.sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (S.sock == INVALID_SOCKET) { http_fail(now, 1); return; }
  if (ioctlsocket(S.sock, FIONBIO, &nb) == SOCKET_ERROR) { http_fail(now, 1); return; }
  to.sin_family = AF_INET;
  to.sin_port = S.port;
  to.sin_addr.s_addr = S.ip;
  rg_u_zero(to.sin_zero, sizeof(to.sin_zero));
  r = connect(S.sock, (struct sockaddr *)&to, sizeof(to));
  S.http_start = now;
  S.http_begin = now;
  S.resp_len = 0;
  S.head_off = 0;
  S.body_off = 0;
  if (r == 0) S.http_state = 2;
  else {
    int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEALREADY) S.http_state = 1;
    else { http_fail(now, 1); return; }
  }
  S.pending = 0;
}

static void http_poll(rg_host *h, uint32_t now)
{
  if (S.sock == INVALID_SOCKET) {
    if (S.pending) start_http(h, now);
    return;
  }
  if (rg_tick_passed(now, S.http_begin, 10000u)) { http_fail(now, 1); return; } /* 오래 멈췄다 깨면 보내던 것을 끊고 다시 보낸다 */
  if (S.http_state == 1) {
    fd_set w, e;
    struct timeval tv;
    int r;
    FD_ZERO(&w); FD_ZERO(&e);
    FD_SET(S.sock, &w); FD_SET(S.sock, &e);
    tv.tv_sec = 0; tv.tv_usec = 0;
    r = select(0, NULL, &w, &e, &tv);
    if (r == SOCKET_ERROR) { http_fail(now, 1); return; }
    if (r > 0 && e.fd_count > 0) { http_fail(now, 1); return; }
    if (r > 0 && w.fd_count > 0) S.http_state = 2;
    else if (rg_tick_passed(now, S.http_start, 3000u)) { http_fail(now, 1); return; }
  }
  if (S.http_state == 2) {
    while (S.head_off < S.head_len) {
      int r = send(S.sock, S.head + S.head_off, S.head_len - S.head_off, 0);
      if (r > 0) S.head_off += r;
      else if (r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) break;
      else { http_fail(now, 1); return; }
    }
    while (S.head_off >= S.head_len && S.body_off < S.body_len) {
      int r = send(S.sock, S.body + S.body_off, S.body_len - S.body_off, 0);
      if (r > 0) S.body_off += r;
      else if (r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) break;
      else { http_fail(now, 1); return; }
    }
    if (S.head_off >= S.head_len && S.body_off >= S.body_len) {
      S.http_state = 3;
      S.http_start = now;
      S.resp_len = 0;
    }
  }
  if (S.http_state == 3) {
    char tmp[256];
    int r = recv(S.sock, tmp, sizeof(tmp), 0);
    if (r > 0) {
      int i, end = -1;
      for (i = 0; i < r && S.resp_len < (int)sizeof(S.resp) - 1; i++)
        S.resp[S.resp_len++] = tmp[i];
      S.resp[S.resp_len] = 0;
      for (i = 0; i < S.resp_len; i++) if (S.resp[i] == '\n') { end = i; break; }
      if (end >= 0) {
        int code = status_code(S.resp, end);
        if (code >= 200 && code <= 299) { http_done(now); return; }
        if (code >= 400 && code <= 499) { http_fail(now, 0); return; }
        http_fail(now, 1);
        return;
      }
      if (S.resp_len >= (int)sizeof(S.resp) - 1) { http_fail(now, 1); return; }
    } else if (r == 0) { http_fail(now, 1); return; }
    else if (WSAGetLastError() != WSAEWOULDBLOCK) { http_fail(now, 1); return; }
  }
}

static int init(rg_host *h)
{
  const rg_cfg *cfg = rg_host_cfg(h);
  DWORD n;
  DWORD un = 128;
  int i;
  rg_u_zero(&S, sizeof(S));
  S.sock = INVALID_SOCKET;
  S.body = (char *)VirtualAlloc(NULL, RG_RGI_BODY_CAP, MEM_RESERVE | MEM_COMMIT,
                                PAGE_READWRITE);
  S.file_body = (char *)VirtualAlloc(NULL, RG_RGI_BODY_CAP, MEM_RESERVE | MEM_COMMIT,
                                     PAGE_READWRITE);
  if (!S.body || !S.file_body) {
    if (S.body) { VirtualFree(S.body, 0, MEM_RELEASE); S.body = NULL; }
    if (S.file_body) { VirtualFree(S.file_body, 0, MEM_RELEASE); S.file_body = NULL; }
  }
  S.portable = cfg->portable;
  S.test_flag = 1;
  for (i = 0; i < 32; i++) if (RG_PUBKEY_REL[i] != 0) S.test_flag = 0;
  if (RG_PRERELEASE) S.test_flag = 1; /* 현장 검증 전에는 열쇠와 상관없이 시험용 */
  if (!GetUserNameW(S.user, &un)) S.user[0] = 0;
  n = 64;
  if (!GetComputerNameW(S.host, &n)) S.host[0] = 0;
  S.os_code = get_os_code();
  make_agent_id(cfg);
  if (cfg->have_site_key) {
    for (i = 0; i < 32; i++) S.key[i] = cfg->site_key[i];
  }
  if (cfg->console[0] && cfg->have_site_key) {
    if (rg_u_w2u(cfg->console, S.console, sizeof(S.console)) > 0 &&
        parse_console(S.console)) {
      WSADATA w;
      if (WSAStartup(MAKEWORD(2, 2), &w) == 0) {
        S.wsa_ok = 1;
        S.have_console = 1;
      }
    }
  }
  S.inited = 1;
  return 0;
}

static void on_verdict(rg_host *h, const rg_verdict *v, const int32_t feat[RG_NFEAT])
{
  const rg_incident *inc = rg_host_incident(h);
  uint32_t now = rg_tick();
  int lvl = v->level;
  int changed = 0;
  int i;
  if (feat) {
    for (i = 0; i < RG_NFEAT; i++) {
      if (S.feat[i] != feat[i]) changed = 1;
      S.feat[i] = feat[i];
    }
  }
  if (S.total != v->total) changed = 1;
  S.total = v->total;
  for (i = 0; i < 9; i++) {
    if (S.fam[i] != v->fam[i]) changed = 1;
    S.fam[i] = v->fam[i];
  }
  if (S.files_est != inc->files_est) changed = 1;
  S.files_est = inc->files_est;
  if (S.nsus != inc->nsus) changed = 1;
  S.nsus = inc->nsus;
  for (i = 0; i < RG_MAX_SUSPECTS; i++) {
    if (S.sus[i].pid != inc->sus[i].pid || S.sus[i].age_s != inc->sus[i].age_s ||
        S.sus[i].wr_kbps != inc->sus[i].wr_kbps || S.sus[i].loc != inc->sus[i].loc)
      changed = 1;
    S.sus[i] = inc->sus[i];
  }
  if (inc->id != S.incident_id) {
    if (inc->id) {
      S.incident_id = inc->id;
      S.began_tick = now;
      S.ntl = 0;
      S.last_level = 0;
      S.recording = 0;
      S.wall_ms = rg_u_unix_ms();
      S.last_file_ms = now - 30000u; /* 바로 쓸 수 있게. 0 은 틱이 2^31 을 넘으면 미래가 된다 */
      S.last_post_ms = now - 30000u;
      S.dirty = 1;
    } else {
      S.incident_id = 0;
      S.ntl = 0;
      S.last_level = 0;
      S.recording = 0;
    }
  }
  if (S.incident_id && lvl != S.last_level) {
    S.wall_ms = rg_u_unix_ms();
    if ((S.recording || lvl >= 1) && S.ntl < RG_RGI_MAX_TL) {
      S.tl[S.ntl].dt = now - S.began_tick;
      S.tl[S.ntl].level = lvl;
      S.ntl++;
    }
    S.last_level = lvl;
    S.dirty = 1;
    if (lvl >= 2) S.recording = 1;
    if (S.recording) { S.want_file = 1; S.want_post = 1; }
  } else if (!S.incident_id) S.last_level = lvl;
  if (changed) S.dirty = 1;
}

static void tick(rg_host *h, uint32_t now)
{
  if (!S.inited) return;
  if (S.worker) {
    DWORD w = WaitForSingleObject(S.worker, 0);
    if (w == WAIT_OBJECT_0 || w == WAIT_FAILED) { CloseHandle(S.worker); S.worker = NULL; }
  }
  if (S.incident_id && S.recording) {
    if (S.want_file) { S.file_pending = 1; S.want_file = 0; }
    if (!S.portable && S.last_level >= 2 &&
        (uint32_t)(now - S.last_file_ms) >= 30000u) {
      S.file_pending = 1;
      S.last_file_ms = now;
    }
    if (S.have_console) {
      if (S.want_post) { S.pending = 1; S.want_post = 0; S.dirty = 0; }
      else if (S.last_level >= 2 && S.dirty &&
               (uint32_t)(now - S.last_post_ms) >= 30000u) {
        S.pending = 1;
        S.dirty = 0;
      }
    }
    if (S.last_level < 2) S.recording = 0;
  }
  if (S.file_pending && !S.worker) start_write_worker(h);
  if (S.have_console) http_poll(h, now);
}

static void rgi_shutdown(rg_host *h)
{
  if (!S.inited) return;
  if (S.incident_id && S.recording && !S.portable) S.file_pending = 1;
  if (S.file_pending && !S.worker) start_write_worker(h);
  if (S.worker) {
    WaitForSingleObject(S.worker, 2000);
    CloseHandle(S.worker);
    S.worker = NULL;
  }
  S.file_pending = 0;
  http_close();
  if (S.wsa_ok) { WSACleanup(); S.wsa_ok = 0; }
  if (S.body) { VirtualFree(S.body, 0, MEM_RELEASE); S.body = NULL; }
  if (S.file_body) { VirtualFree(S.file_body, 0, MEM_RELEASE); S.file_body = NULL; }
  S.inited = 0;
}

const rg_module rg_mod_svc = { "svc", init, tick, on_verdict, rgi_shutdown };