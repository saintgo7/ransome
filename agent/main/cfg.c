#include "agent.h"
#include <shlobj.h>

static uint8_t cfg_bytes[65537] RG_BSS;
static wchar_t cfg_wide[40000] RG_BSS;
static wchar_t excl_tmp[RG_FULL_MAXW] RG_BSS;
static wchar_t cfg_nt[RG_FULL_MAXW] RG_BSS;

void cfg_defaults(rg_host *h) {
  memset(&h->cfg, 0, sizeof h->cfg);
  h->cfg.canary = 1;
  h->cfg.stop_action = 0;
  h->cfg.lan_port = 0;
  h->cfg.preexist_sec = 600;
  h->cfg.auto_stop_sec = 0;
}

static wchar_t *trim(wchar_t *s) {
  wchar_t *e;
  while (*s == L' ' || *s == L'\t') s++;
  e = s + rg_w_len(s);
  while (e > s && (e[-1] == L' ' || e[-1] == L'\t' || e[-1] == L'\r')) e--;
  *e = 0;
  return s;
}

static int key_is(const wchar_t *k, const char *ascii) {
  wchar_t w[40];
  int i = 0;
  while (ascii[i] && i < 39) { w[i] = (wchar_t)ascii[i]; i++; }
  w[i] = 0;
  return rg_w_ieq(k, w);
}

static int val_bool(const wchar_t *v) {
  if (v[0] == L'0' && v[1] == 0) return 0;
  if (v[0] == L'1' && v[1] == 0) return 1;
  if (rg_w_ieq(v, L"true") || rg_w_ieq(v, L"on") || rg_w_ieq(v, L"yes")) return 1;
  if (rg_w_ieq(v, L"false") || rg_w_ieq(v, L"off") || rg_w_ieq(v, L"no")) return 0;
  return -1;
}

static int num_full(const wchar_t *v, uint32_t *out) {
  uint32_t n = 0;
  int any = 0;
  while (*v >= L'0' && *v <= L'9') { n = n * 10u + (uint32_t)(*v - L'0'); v++; any = 1; }
  while (*v == L' ' || *v == L'\t') v++;
  if (!any || *v) return 0;
  *out = n;
  return 1;
}

static int hex_val(wchar_t c) {
  if (c >= L'0' && c <= L'9') return c - L'0';
  if (c >= L'a' && c <= L'f') return c - L'a' + 10;
  if (c >= L'A' && c <= L'F') return c - L'A' + 10;
  return -1;
}

static int hex_bytes(const wchar_t *v, unsigned char *out, int min_b, int max_b, int *out_n) {
  int n = 0;
  while (*v == L' ' || *v == L'\t') v++;
  while (*v) {
    int a, b;
    if (n >= max_b) return 0;
    a = hex_val(v[0]);
    b = hex_val(v[1]);
    if (a < 0 || b < 0) return 0;
    out[n++] = (unsigned char)((a << 4) | b);
    v += 2;
    while (*v == L' ' || *v == L'\t') v++;
  }
  if (n < min_b) return 0;
  *out_n = n;
  return 1;
}

static int ipv4_part(const wchar_t **p, int *val) {
  uint32_t n = 0;
  int digits = 0;
  while (**p >= L'0' && **p <= L'9') { n = n * 10u + (uint32_t)(**p - L'0'); (*p)++; digits++; if (n > 255) return 0; }
  if (!digits) return 0;
  *val = (int)n;
  return 1;
}

static int ipv4_ok(const wchar_t *v, int with_port) {
  int i, x;
  for (i = 0; i < 4; i++) {
    if (!ipv4_part(&v, &x)) return 0;
    if (i < 3) { if (*v != L'.') return 0; v++; }
  }
  if (!with_port) return *v == 0;
  if (*v != L':') return 0;
  v++;
  {
    uint32_t port = 0;
    int digits = 0;
    while (*v >= L'0' && *v <= L'9') { port = port * 10u + (uint32_t)(*v - L'0'); v++; digits++; if (port > 65535) return 0; }
    if (!digits || *v) return 0;
  }
  return 1;
}

static void info_key(rg_host *h, const char *key) {
  char line[64];
  int p = 0;
  p = rg_app(line, p, "RG INFO ini ");
  p = rg_app(line, p, key);
  rg_host_log(h, line);
}

static void split_roots(rg_host *h, wchar_t *v, int roots) {
  wchar_t *p = v;
  wchar_t *start = v;
  int count = roots ? h->cfg.nroots : h->cfg.nexclude;
  int maxn = roots ? RG_MAX_ROOTS : 16;
  for (;; p++) {
    if (*p == L'|' || *p == 0) {
      wchar_t save = *p;
      wchar_t *item;
      *p = 0;
      item = trim(start);
      if (*item && count < maxn) {
        if (roots) rg_w_copy(h->cfg.roots[count], MAX_PATH, item);
        else rg_w_copy(h->cfg.exclude[count], MAX_PATH, item);
        count++;
      }
      if (!save) break;
      start = p + 1;
    }
  }
  if (roots) h->cfg.nroots = count;
  else h->cfg.nexclude = count;
}

static void set_hex_key(rg_host *h, const wchar_t *val, int is_pin) {
  unsigned char tmp[32];
  int n = 0;
  if (!hex_bytes(val, tmp, 32, 32, &n) || n != 32) {
    if (is_pin) { h->cfg.have_pin = 0; info_key(h, "pin_hash"); }
    else { h->cfg.have_site_key = 0; info_key(h, "site_key"); }
    return;
  }
  if (is_pin) { memcpy(h->cfg.pin_hash, tmp, 32); h->cfg.have_pin = 1; }
  else { memcpy(h->cfg.site_key, tmp, 32); h->cfg.have_site_key = 1; }
}

static void set_known_magic(rg_host *h, wchar_t *val) {
  unsigned char bytes[16][16];
  int lens[16];
  int n = 0;
  wchar_t *p = val;
  wchar_t *start = val;
  for (;; p++) {
    if (*p == L',' || *p == 0) {
      wchar_t save = *p;
      wchar_t *item;
      int blen = 0;
      *p = 0;
      item = trim(start);
      if (!*item || n >= 16 || !hex_bytes(item, bytes[n], 4, 16, &blen)) {
        h->cfg.nknown_magic = 0;
        info_key(h, "known_magic");
        return;
      }
      lens[n] = blen;
      n++;
      if (!save) break;
      start = p + 1;
    }
  }
  memcpy(h->cfg.known_magic, bytes, sizeof bytes);
  memcpy(h->cfg.known_magic_len, lens, sizeof lens);
  h->cfg.nknown_magic = n;
}

int cfg_load(rg_host *h, const wchar_t *path) {
  HANDLE f;
  DWORD got = 0;
  LARGE_INTEGER fsz;
  uint32_t size = 0;
  wchar_t *base;
  wchar_t *line;
  int active = 1;
  rg_nt_path(cfg_nt, RG_FULL_MAXW, path);
  f = CreateFileW(cfg_nt, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (f == INVALID_HANDLE_VALUE) return -1;
  fsz.QuadPart = 0;
  if (GetFileSizeEx(f, &fsz) && fsz.QuadPart > 0) size = fsz.QuadPart > 65536 ? 65536u : (uint32_t)fsz.QuadPart;
  if (size && !ReadFile(f, cfg_bytes, size, &got, NULL)) got = 0;
  CloseHandle(f);
  cfg_bytes[got] = 0;
  base = cfg_wide;
  if (got >= 3 && cfg_bytes[0] == 0xEF && cfg_bytes[1] == 0xBB && cfg_bytes[2] == 0xBF) {
    rg_w_from_utf8((const char *)cfg_bytes + 3, base, 40000);
  } else {
    rg_w_from_utf8((const char *)cfg_bytes, base, 40000);
  }
  line = base;
  while (*line) {
    wchar_t *next = line;
    wchar_t *eq;
    wchar_t *key;
    wchar_t *val;
    while (*next && *next != L'\n') next++;
    if (*next) { *next = 0; next++; }
    line = trim(line);
    if (!*line || *line == L'#' || *line == L';') { line = next; continue; }
    if (*line == L'[') {
      wchar_t *e = line + rg_w_len(line);
      if (e > line + 1 && e[-1] == L']') {
        e[-1] = 0;
        active = key_is(line + 1, "ransome");
      }
      line = next;
      continue;
    }
    if (!active) { line = next; continue; }
    eq = line;
    while (*eq && *eq != L'=') eq++;
    if (!*eq) { line = next; continue; }
    *eq = 0;
    key = trim(line);
    val = trim(eq + 1);
    if (key_is(key, "site_name")) rg_w_copy(h->cfg.site_name, 64, val);
    else if (key_is(key, "contact_name")) rg_w_copy(h->cfg.contact_name, 64, val);
    else if (key_is(key, "contact_phone")) rg_w_copy(h->cfg.contact_phone, 32, val);
    else if (key_is(key, "lang")) {
      if (rg_w_ieq(val, L"en") || rg_w_ieq(val, L"english")) h->cfg.lang_en = 1;
      else if (rg_w_ieq(val, L"ko") || rg_w_ieq(val, L"korean")) h->cfg.lang_en = 0;
      else { h->cfg.lang_en = 0; info_key(h, "lang"); }
    } else if (key_is(key, "watch_roots")) split_roots(h, val, 1);
    else if (key_is(key, "exclude")) split_roots(h, val, 0);
    else if (key_is(key, "lan_enable")) {
      int b = val_bool(val);
      if (b < 0) { h->cfg.lan_enable = 0; info_key(h, "lan_enable"); } else h->cfg.lan_enable = b;
    } else if (key_is(key, "lan_port")) {
      uint32_t n;
      if (!num_full(val, &n) || n > 65535) { h->cfg.lan_port = 0; info_key(h, "lan_port"); }
      else h->cfg.lan_port = (int)n;
    } else if (key_is(key, "lan_dest")) {
      if (*val && !ipv4_ok(val, 0)) { h->cfg.lan_dest[0] = 0; info_key(h, "lan_dest"); }
      else rg_w_copy(h->cfg.lan_dest, 64, val);
    } else if (key_is(key, "site_key")) set_hex_key(h, val, 0);
    else if (key_is(key, "console")) {
      if (*val && !ipv4_ok(val, 1)) { h->cfg.console[0] = 0; info_key(h, "console"); }
      else rg_w_copy(h->cfg.console, 64, val);
    } else if (key_is(key, "canary")) {
      int b = val_bool(val);
      if (b < 0) { h->cfg.canary = 1; info_key(h, "canary"); } else h->cfg.canary = b;
    } else if (key_is(key, "stop_action")) {
      if (val[0] == L'0' && val[1] == 0) h->cfg.stop_action = 0;
      else if (val[0] == L'1' && val[1] == 0) h->cfg.stop_action = 1;
      else if (val[0] == L'2' && val[1] == 0) h->cfg.stop_action = 2;
      else if (rg_w_ieq(val, L"hibernate")) h->cfg.stop_action = 0;
      else if (rg_w_ieq(val, L"poweroff")) h->cfg.stop_action = 1;
      else if (rg_w_ieq(val, L"none")) h->cfg.stop_action = 2;
      else { h->cfg.stop_action = 0; info_key(h, "stop_action"); }
    } else if (key_is(key, "order")) {
      if (val[0] == L'0' && val[1] == 0) h->cfg.unplug_first = 0;
      else if (val[0] == L'1' && val[1] == 0) h->cfg.unplug_first = 1;
      else if (rg_w_ieq(val, L"unplug_first")) h->cfg.unplug_first = 1;
      else if (rg_w_ieq(val, L"normal")) h->cfg.unplug_first = 0;
      else { h->cfg.unplug_first = 0; info_key(h, "order"); }
    } else if (key_is(key, "no_poweroff")) {
      int b = val_bool(val);
      if (b < 0) { h->cfg.no_poweroff = 0; info_key(h, "no_poweroff"); } else h->cfg.no_poweroff = b;
    } else if (key_is(key, "auto_stop_sec")) {
      uint32_t n;
      if (!num_full(val, &n)) { h->cfg.auto_stop_sec = 0; info_key(h, "auto_stop_sec"); }
      else h->cfg.auto_stop_sec = n == 0 ? 0 : n < RG_AUTO_STOP_MIN ? RG_AUTO_STOP_MIN : n > RG_AUTO_STOP_MAX ? RG_AUTO_STOP_MAX : (int)n; /* 너무 짧으면 사람이 알아챌 틈이 없다 */
    } else if (key_is(key, "pin_hash")) set_hex_key(h, val, 1);
    else if (key_is(key, "record_only")) {
      int b = val_bool(val);
      if (b < 0) { h->cfg.record_only = 0; info_key(h, "record_only"); } else h->cfg.record_only = b;
    } else if (key_is(key, "preexist_sec")) {
      uint32_t n;
      if (!num_full(val, &n)) { h->cfg.preexist_sec = 600; info_key(h, "preexist_sec"); }
      else h->cfg.preexist_sec = (int)n;
    } else if (key_is(key, "known_magic")) set_known_magic(h, val);
    line = next;
  }
  return 0;
}

static void excl_add(rg_host *h, const wchar_t *path) {
  wchar_t plain[MAX_PATH];
  int i, n;
  if (path == NULL || !path[0]) return;
  rg_plain_path(plain, MAX_PATH, path);
  n = rg_w_len(plain);
  while (n > 1 && (plain[n - 1] == L'\\' || plain[n - 1] == L'/') && !(n == 3 && plain[1] == L':')) {
    plain[--n] = 0;
  }
  if (!plain[0]) return;
  for (i = 0; i < h->nexcl; i++) if (rg_w_ieq(h->excl[i], plain)) return;
  if (h->nexcl >= 24) return;
  rg_w_copy(h->excl[h->nexcl], MAX_PATH, plain);
  h->nexcl++;
}

void cfg_build_exclusions(rg_host *h) {
  wchar_t buf[MAX_PATH];
  int i;
  h->nexcl = 0;
  if (GetWindowsDirectoryW(buf, MAX_PATH)) excl_add(h, buf);
  if (GetEnvironmentVariableW(L"ProgramFiles", buf, MAX_PATH)) excl_add(h, buf);
  if (GetEnvironmentVariableW(L"ProgramFiles(x86)", buf, MAX_PATH)) excl_add(h, buf);
  if (GetEnvironmentVariableW(L"ProgramW6432", buf, MAX_PATH)) excl_add(h, buf);
  if (GetTempPathW(MAX_PATH, buf)) excl_add(h, buf);
  if (SHGetFolderPathW(NULL, CSIDL_COMMON_APPDATA, NULL, SHGFP_TYPE_CURRENT, buf) == S_OK) excl_add(h, buf);
  /* 모든 사용자 폴더가 있는 곳 = 내 사용자 폴더의 한 칸 위 */
  h->users[0] = 0;
  if (SHGetFolderPathW(NULL, CSIDL_PROFILE, NULL, SHGFP_TYPE_CURRENT, buf) == S_OK) {
    i = rg_w_len(buf);
    while (i > 0 && buf[i] != L'\\') i--;
    buf[i] = 0;
    if (i > 2) rg_w_copy(h->users, MAX_PATH, buf);
  }
  for (i = 0; i < h->cfg.nexclude; i++) excl_add(h, h->cfg.exclude[i]);
}

/* 프로그램이 종일 파일을 바꾸는 곳: 사용자마다의 프로그램 자료 폴더, 디스크마다의 휴지통과 시스템 폴더 */
static int busy_place(const rg_host *h, const wchar_t *p) {
  if (p[0] && p[1] == L':' && p[2] == L'\\' &&
      (rg_w_under(p + 3, L"$Recycle.Bin") || rg_w_under(p + 3, L"$Windows.~BT") || rg_w_under(p + 3, L"$WinREAgent") || rg_w_under(p + 3, L"RECYCLER") || rg_w_under(p + 3, L"System Volume Information"))) return 1;
  if (h->users[0] && rg_w_under(p, h->users)) {
    p += rg_w_len(h->users);
    if (*p == L'\\') p++;
    while (*p && *p != L'\\') p++;       /* 사용자 이름 */
    if (*p == L'\\') p++;
    return rg_w_under(p, L"AppData") || rg_w_under(p, L"Application Data") || rg_w_under(p, L"Local Settings");
  }
  return 0;
}

int cfg_path_excluded(rg_host *h, int root, const wchar_t *path) {
  int i;
  if (root >= 0 && h->roots[root].exempt_exclude) return 0;
  rg_plain_path(excl_tmp, RG_FULL_MAXW, path);
  for (i = 0; i < h->nexcl; i++) {
    if (rg_w_under(excl_tmp, h->excl[i])) return 1;
  }
  return busy_place(h, excl_tmp);
}