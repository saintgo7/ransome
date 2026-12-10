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
  int pending;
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
    if (ulen > 0 && prefix_ci(tmp + i, S.user) &&
        !(i > 0 && tmp[i - 1] == L'%') && tmp[i + ulen] != L'%') {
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

static int write_report(void)
{
  wchar_t dir[MAX_PATH];
  wchar_t path[MAX_PATH];
  wchar_t tmp[MAX_PATH];
  wchar_t id[16];
  HANDLE f;
  DWORD written = 0;
  int ok = 0;
  if (S.portable) return 0;
  if (!rg_u_incidents_dir(dir, MAX_PATH)) return 0;
  if (GetFileAttributesW(dir) == INVALID_FILE_ATTRIBUTES && !rg_u_ensure_incidents()) return 0;
  rg_u_hex8(id, S.incident_id);
  if (!rg_u_join(path, MAX_PATH, dir, id)) return 0;
  catw(path, L".json", MAX_PATH);
  if (!rg_u_join(tmp, MAX_PATH, dir, L"rgi")) return 0;
  catw(tmp, id, MAX_PATH);
  {
    wchar_t tick[16];
    rg_u_hex8(tick, (uint32_t)GetTickCount());
    catw(tmp, tick, MAX_PATH);
  }
  catw(tmp, L".tmp", MAX_PATH);
  f = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (f == INVALID_HANDLE_VALUE) return 0;
  ok = WriteFile(f, S.file_body, (DWORD)S.file_len, &written, NULL) &&
       written == (DWORD)S.file_len;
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

static void http_fail(uint32_t now)
{
  http_close();
  if (S.retries < 3) {
    S.retries++;
    S.next_try = now + (1000u << (S.retries - 1));
    S.pending = 1;
  } else {
    S.retries = 0;
    S.pending = 0;
  }
}

static void http_done(uint32_t now)
{
  http_close();
  S.retries = 0;
  S.last_post_ms = now;
}

static void start_http(rg_host *h, uint32_t now)
{
  struct sockaddr_in to;
  u_long nb = 1;
  int r;
  if (!S.have_console || S.sock != INVALID_SOCKET) return;
  if ((int32_t)(now - S.next_try) < 0) return;
  if (!build_body(h, S.body, RG_RGI_BODY_CAP, &S.body_len)) { S.pending = 0; return; }
  build_head();
  S.sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (S.sock == INVALID_SOCKET) { http_fail(now); return; }
  if (ioctlsocket(S.sock, FIONBIO, &nb) == SOCKET_ERROR) { http_fail(now); return; }
  to.sin_family = AF_INET;
  to.sin_port = S.port;
  to.sin_addr.s_addr = S.ip;
  for (r = 0; r < (int)sizeof(to.sin_zero); r++) to.sin_zero[r] = 0;
  r = connect(S.sock, (struct sockaddr *)&to, sizeof(to));
  S.http_start = now;
  S.head_off = 0;
  S.body_off = 0;
  if (r == 0) S.http_state = 2;
  else {
    int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEALREADY) S.http_state = 1;
    else { http_fail(now); return; }
  }
  S.pending = 0;
}

static void http_poll(rg_host *h, uint32_t now)
{
  if (S.sock == INVALID_SOCKET) {
    if (S.pending) start_http(h, now);
    return;
  }
  if (S.http_state == 1) {
    fd_set w, e;
    struct timeval tv;
    int r;
    FD_ZERO(&w); FD_ZERO(&e);
    FD_SET(S.sock, &w); FD_SET(S.sock, &e);
    tv.tv_sec = 0; tv.tv_usec = 0;
    r = select(0, NULL, &w, &e, &tv);
    if (r == SOCKET_ERROR) { http_fail(now); return; }
    if (r > 0 && e.fd_count > 0) { http_fail(now); return; }
    if (r > 0 && w.fd_count > 0) S.http_state = 2;
    else if ((int32_t)(now - S.http_start) >= 3000) { http_fail(now); return; }
  }
  if (S.http_state == 2) {
    while (S.head_off < S.head_len) {
      int r = send(S.sock, S.head + S.head_off, S.head_len - S.head_off, 0);
      if (r > 0) S.head_off += r;
      else if (r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) break;
      else { http_fail(now); return; }
    }
    while (S.head_off >= S.head_len && S.body_off < S.body_len) {
      int r = send(S.sock, S.body + S.body_off, S.body_len - S.body_off, 0);
      if (r > 0) S.body_off += r;
      else if (r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) break;
      else { http_fail(now); return; }
    }
    if (S.head_off >= S.head_len && S.body_off >= S.body_len) {
      S.http_state = 3;
      S.http_start = now;
    }
  }
  if (S.http_state == 3) {
    char tmp[512];
    int r = recv(S.sock, tmp, sizeof(tmp), 0);
    if (r > 0) { /* 응답은 버린다 */ }
    else if (r == 0) { http_done(now); return; }
    else if (WSAGetLastError() != WSAEWOULDBLOCK) { http_done(now); return; }
    if ((int32_t)(now - S.http_start) >= 2000) { http_done(now); return; }
  }
}

static int init(rg_host *h)
{
  const rg_cfg *cfg = rg_host_cfg(h);
  DWORD n;
  DWORD un = 128;
  int i;
  for (i = 0; i < (int)sizeof(S); i++) ((unsigned char *)&S)[i] = 0;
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
  uint32_t now = GetTickCount();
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
      S.last_file_ms = 0;
      S.last_post_ms = 0;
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
  if (S.incident_id && S.recording) {
    if (S.want_file) {
      if (!S.portable && build_body(h, S.file_body, RG_RGI_BODY_CAP, &S.file_len)) {
        write_report();
        S.last_file_ms = now;
      }
      S.want_file = 0;
    } else if (!S.portable && S.last_level >= 2 &&
               (int32_t)(now - S.last_file_ms) >= 30000) {
      if (build_body(h, S.file_body, RG_RGI_BODY_CAP, &S.file_len)) {
        write_report();
        S.last_file_ms = now;
      }
    }
    if (S.have_console) {
      if (S.want_post) { S.pending = 1; S.want_post = 0; S.dirty = 0; }
      else if (S.last_level >= 2 && S.dirty &&
               (int32_t)(now - S.last_post_ms) >= 30000) {
        S.pending = 1;
        S.dirty = 0;
      }
    }
    if (S.last_level < 2) S.recording = 0;
  }
  if (S.have_console) http_poll(h, now);
}

static void rgi_shutdown(rg_host *h)
{
  if (!S.inited) return;
  if (S.incident_id && S.recording && !S.portable) {
    if (build_body(h, S.file_body, RG_RGI_BODY_CAP, &S.file_len)) write_report();
  }
  http_close();
  if (S.wsa_ok) { WSACleanup(); S.wsa_ok = 0; }
  if (S.body) { VirtualFree(S.body, 0, MEM_RELEASE); S.body = NULL; }
  if (S.file_body) { VirtualFree(S.file_body, 0, MEM_RELEASE); S.file_body = NULL; }
  S.inited = 0;
}

const rg_module rg_mod_svc = { "svc", init, tick, on_verdict, rgi_shutdown };