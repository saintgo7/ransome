#include "agent.h"

static uint8_t cfg_bytes[65537] RG_BSS;
static wchar_t cfg_wide[40000] RG_BSS;
static wchar_t excl_tmp[RG_FULL_MAXW] RG_BSS;
static wchar_t cfg_nt[RG_FULL_MAXW] RG_BSS;

void cfg_defaults(rg_host *h) {
  memset(&h->cfg, 0, sizeof h->cfg);
  h->cfg.canary = 1;
  h->cfg.stop_action = 0;
  h->cfg.lan_port = 0;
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
  if (*v == L'0' || *v == L'n' || *v == L'N' || *v == L'f' || *v == L'F') return 0;
  return 1;
}

static int val_int(const wchar_t *v) {
  int ok = 0;
  uint32_t n = rg_parse_u32(v, &ok);
  return ok ? (int)n : 0;
}

static void split_list(rg_host *h, wchar_t *v, int roots) {
  wchar_t *p = v;
  wchar_t *start = v;
  wchar_t sep = L';';
  int count = roots ? h->cfg.nroots : h->cfg.nexclude;
  int maxn = roots ? RG_MAX_ROOTS : 16;
  {
    int has_semi = 0, has_comma = 0;
    for (p = v; *p; p++) {
      if (*p == L';' || *p == L'|') has_semi = 1;
      else if (*p == L',') has_comma = 1;
    }
    if (!has_semi && has_comma) sep = L',';
  }
  p = v;
  for (;; p++) {
    if (*p == sep || (sep != L'|' && *p == L'|') || *p == 0) {
      wchar_t save = *p;
      wchar_t *item;
      *p = 0;
      item = trim(start);
      if (*item && count < maxn) {
        if (roots) { rg_w_copy(h->cfg.roots[count], MAX_PATH, item); }
        else { rg_w_copy(h->cfg.exclude[count], MAX_PATH, item); }
        count++;
      }
      if (!save) break;
      start = p + 1;
    }
  }
  if (roots) h->cfg.nroots = count;
  else h->cfg.nexclude = count;
}

int cfg_load(rg_host *h, const wchar_t *path) {
  HANDLE f;
  DWORD got = 0;
  LARGE_INTEGER fsz;
  uint32_t size = 0;
  wchar_t *base;
  wchar_t *line;
  int ok = -1;
  rg_nt_path(cfg_nt, RG_FULL_MAXW, path);
  f = CreateFileW(cfg_nt, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (f == INVALID_HANDLE_VALUE) return -1;
  fsz.QuadPart = 0;
  if (GetFileSizeEx(f, &fsz) && fsz.QuadPart > 0) size = fsz.QuadPart > 65536 ? 65536u : (uint32_t)fsz.QuadPart;
  if (size > 65536u) size = 65536u;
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
    eq = line;
    while (*eq && *eq != L'=') eq++;
    if (!*eq) { line = next; continue; }
    *eq = 0;
    key = trim(line);
    val = trim(eq + 1);
    if (key_is(key, "site_name")) rg_w_copy(h->cfg.site_name, 64, val);
    else if (key_is(key, "contact_name")) rg_w_copy(h->cfg.contact_name, 64, val);
    else if (key_is(key, "contact_phone")) rg_w_copy(h->cfg.contact_phone, 32, val);
    else if (key_is(key, "lang")) h->cfg.lang_en = (val[0] == L'e' || val[0] == L'E');
    else if (key_is(key, "watch_roots")) split_list(h, val, 1);
    else if (key_is(key, "exclude")) split_list(h, val, 0);
    else if (key_is(key, "lan_enable")) h->cfg.lan_enable = val_bool(val);
    else if (key_is(key, "lan_port")) h->cfg.lan_port = val_int(val);
    else if (key_is(key, "canary")) h->cfg.canary = val_bool(val);
    else if (key_is(key, "stop_action")) {
      if (val[0] == L'0' || val[0] == L'1' || val[0] == L'2') h->cfg.stop_action = val_int(val);
      else if (*val == L'p' || *val == L'P') h->cfg.stop_action = 1;
      else if (*val == L'n' || *val == L'N') h->cfg.stop_action = 2;
      else h->cfg.stop_action = 0;
    } else if (key_is(key, "order")) {
      h->cfg.unplug_first = (*val == L'u' || *val == L'U' || val_int(val) == 1);
    } else if (key_is(key, "no_poweroff")) h->cfg.no_poweroff = val_bool(val);
    else if (key_is(key, "record_only")) h->cfg.record_only = val_bool(val);
    line = next;
  }
  ok = 0;
  return ok;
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
  for (i = 0; i < h->cfg.nexclude; i++) excl_add(h, h->cfg.exclude[i]);
}

int cfg_path_excluded(rg_host *h, int root, const wchar_t *path) {
  int i;
  if (root >= 0 && h->roots[root].exempt_exclude) return 0;
  rg_plain_path(excl_tmp, RG_FULL_MAXW, path);
  for (i = 0; i < h->nexcl; i++) {
    if (rg_w_under(excl_tmp, h->excl[i])) return 1;
  }
  return 0;
}