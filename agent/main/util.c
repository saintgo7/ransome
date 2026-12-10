#include "agent.h"

int rg_w_len(const wchar_t *s) { int n = 0; while (s[n]) n++; return n; }

void rg_w_copy(wchar_t *d, int cap, const wchar_t *s) {
  int i = 0;
  if (cap <= 0) return;
  while (s[i] && i < cap - 1) { d[i] = s[i]; i++; }
  d[i] = 0;
}

int rg_w_join(wchar_t *d, int cap, const wchar_t *dir, const wchar_t *name) {
  int n = rg_w_len(dir);
  int i = 0;
  int need_sep = n > 0 && dir[n - 1] != L'\\' && dir[n - 1] != L'/';
  if (cap <= 0) return 0;
  if (n + need_sep + rg_w_len(name) + 1 > cap) { d[0] = 0; return 0; }
  while (*dir) *d++ = *dir++;
  if (need_sep) *d++ = L'\\';
  while (name[i]) { *d++ = name[i]; i++; }
  *d = 0;
  return 1;
}

static int ascii_lower(int c) { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; }

int rg_w_ieq(const wchar_t *a, const wchar_t *b) {
  while (*a && *b) {
    int ca = *a, cb = *b;
    if (ca == L'/') ca = L'\\';
    if (cb == L'/') cb = L'\\';
    if (ascii_lower(ca) != ascii_lower(cb)) return 0;
    a++; b++;
  }
  return *a == 0 && *b == 0;
}

int rg_w_under(const wchar_t *path, const wchar_t *prefix) {
  int i = 0;
  int plen = rg_w_len(prefix);
  while (plen > 0 && (prefix[plen - 1] == L'\\' || prefix[plen - 1] == L'/')) plen--;
  if (plen == 0) return 0;
  for (i = 0; i < plen; i++) {
    int ca = path[i], cb = prefix[i];
    if (ca == 0) return 0;
    if (ca == L'/') ca = L'\\';
    if (cb == L'/') cb = L'\\';
    if (ascii_lower(ca) != ascii_lower(cb)) return 0;
  }
  return path[plen] == 0 || path[plen] == L'\\' || path[plen] == L'/';
}

/* UTF-16LE -> UTF-8. cap 은 NUL 포함 크기. 반환은 NUL 제외 길이. */
int rg_utf8_from_w(const wchar_t *w, char *out, int cap) {
  int pos = 0;
  if (cap <= 0) return 0;
  while (*w) {
    uint32_t cp = (uint32_t)*w++;
    uint8_t b[4];
    int n, i;
    if (cp >= 0xD800u && cp <= 0xDBFFu && *w >= 0xDC00 && *w <= 0xDFFF) {
      cp = 0x10000u + ((cp - 0xD800u) << 10) + ((uint32_t)*w - 0xDC00u);
      w++;
    } else if (cp >= 0xD800u && cp <= 0xDFFFu) {
      cp = 0xFFFDu;
    }
    if (cp < 0x80u) { b[0] = (uint8_t)cp; n = 1; }
    else if (cp < 0x800u) { b[0] = (uint8_t)(0xC0u | (cp >> 6)); b[1] = (uint8_t)(0x80u | (cp & 0x3Fu)); n = 2; }
    else if (cp < 0x10000u) { b[0] = (uint8_t)(0xE0u | (cp >> 12)); b[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu)); b[2] = (uint8_t)(0x80u | (cp & 0x3Fu)); n = 3; }
    else { b[0] = (uint8_t)(0xF0u | (cp >> 18)); b[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu)); b[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu)); b[3] = (uint8_t)(0x80u | (cp & 0x3Fu)); n = 4; }
    if (pos + n >= cap) break;
    for (i = 0; i < n; i++) out[pos++] = (char)b[i];
  }
  out[pos] = 0;
  return pos;
}

void rg_plain_path(wchar_t *dst, int cap, const wchar_t *src) {
  int n = 0;
  if (src[0] == L'\\' && src[1] == L'\\' && src[2] == L'?' && src[3] == L'\\') {
    if ((src[4] == L'U' || src[4] == L'u') && (src[5] == L'N' || src[5] == L'n') &&
        (src[6] == L'C' || src[6] == L'c') && src[7] == L'\\') {
      if (cap < 3) { if (cap) dst[0] = 0; return; }
      dst[n++] = L'\\'; dst[n++] = L'\\';
      src += 8;
      while (*src && n < cap - 1) dst[n++] = *src++;
      dst[n] = 0;
      return;
    }
    src += 4;
  }
  while (*src && n < cap - 1) dst[n++] = *src++;
  dst[n] = 0;
}

int rg_path_to_u8(const wchar_t *w, char *out, int cap) {
  if (w[0] == L'\\' && w[1] == L'\\' && w[2] == L'?' && w[3] == L'\\') {
    if ((w[4] == L'U' || w[4] == L'u') && (w[5] == L'N' || w[5] == L'n') &&
        (w[6] == L'C' || w[6] == L'c') && w[7] == L'\\') {
      int n;
      if (cap < 3) { if (cap > 0) out[0] = 0; return 0; }
      out[0] = '\\'; out[1] = '\\';
      n = rg_utf8_from_w(w + 8, out + 2, cap - 2);
      return n + 2;
    }
    w += 4;
  }
  return rg_utf8_from_w(w, out, cap);
}

static int utf8_decode(const uint8_t *s, uint32_t *cp) {
  uint8_t c = s[0];
  if (c < 0x80u) { *cp = c; return 1; }
  if (c >= 0xC2u && c <= 0xDFu && (s[1] & 0xC0u) == 0x80u) {
    *cp = ((uint32_t)(c & 0x1Fu) << 6) | (uint32_t)(s[1] & 0x3Fu); return 2;
  }
  if (c >= 0xE0u && c <= 0xEFu && (s[1] & 0xC0u) == 0x80u && (s[2] & 0xC0u) == 0x80u) {
    *cp = ((uint32_t)(c & 0x0Fu) << 12) | ((uint32_t)(s[1] & 0x3Fu) << 6) | (uint32_t)(s[2] & 0x3Fu); return 3;
  }
  if (c >= 0xF0u && c <= 0xF4u && (s[1] & 0xC0u) == 0x80u && (s[2] & 0xC0u) == 0x80u && (s[3] & 0xC0u) == 0x80u) {
    *cp = ((uint32_t)(c & 7u) << 18) | ((uint32_t)(s[1] & 0x3Fu) << 12) | ((uint32_t)(s[2] & 0x3Fu) << 6) | (uint32_t)(s[3] & 0x3Fu); return 4;
  }
  *cp = 0xFFFDu;
  return 1;
}

int rg_w_from_utf8(const char *s, wchar_t *out, int cap) {
  int pos = 0;
  const uint8_t *p = (const uint8_t *)s;
  if (cap <= 0) return 0;
  while (*p) {
    uint32_t cp;
    int n = utf8_decode(p, &cp);
    p += n;
    if (cp >= 0x10000u) {
      if (pos + 2 >= cap) break;
      cp -= 0x10000u;
      out[pos++] = (wchar_t)(0xD800u + (cp >> 10));
      out[pos++] = (wchar_t)(0xDC00u + (cp & 0x3FFu));
    } else {
      if (pos + 1 >= cap) break;
      out[pos++] = (wchar_t)cp;
    }
  }
  out[pos] = 0;
  return pos;
}

void rg_nt_path(wchar_t *dst, int cap, const wchar_t *src) {
  int n = rg_w_len(src);
  if (n >= 4 && src[0] == L'\\' && src[1] == L'\\' && src[2] == L'?' && src[3] == L'\\') {
    rg_w_copy(dst, cap, src);
    return;
  }
  if (n >= 2 && src[0] == L'\\' && src[1] == L'\\') {
    if (cap < n + 9) { dst[0] = 0; return; }
    dst[0] = L'\\'; dst[1] = L'\\'; dst[2] = L'?'; dst[3] = L'\\';
    dst[4] = L'U'; dst[5] = L'N'; dst[6] = L'C'; dst[7] = L'\\';
    rg_w_copy(dst + 8, cap - 8, src + 2);
    return;
  }
  if (n >= MAX_PATH - 12) {
    if (cap < n + 5) { dst[0] = 0; return; }
    dst[0] = L'\\'; dst[1] = L'\\'; dst[2] = L'?'; dst[3] = L'\\';
    rg_w_copy(dst + 4, cap - 4, src);
    return;
  }
  rg_w_copy(dst, cap, src);
}

uint32_t rg_fnv_bytes(const uint8_t *p, size_t n) {
  uint32_t h = 2166136261u;
  size_t i;
  for (i = 0; i < n; i++) h = (h ^ p[i]) * 16777619u;
  return h;
}

uint64_t rg_wall_ms(void) {
  FILETIME ft;
  uint64_t v;
  GetSystemTimeAsFileTime(&ft);
  v = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
  if (v < 116444736000000000ULL) return 0;
  return (v - 116444736000000000ULL) / 10000ULL;
}

uint32_t rg_wall_sec(void) {
  FILETIME ft;
  uint64_t v;
  GetSystemTimeAsFileTime(&ft);
  v = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
  v /= 10000000ULL;
  if (v < 11644473600ULL) return 0;
  return (uint32_t)(v - 11644473600ULL);
}

uint32_t rg_ft_sec(const FILETIME *ft) {
  uint64_t v = ((uint64_t)ft->dwHighDateTime << 32) | ft->dwLowDateTime;
  v /= 10000000ULL;
  if (v < 11644473600ULL) return 0;
  return (uint32_t)(v - 11644473600ULL);
}

/* 헌 파일인지. 오래된 PC 는 시계가 과거로 돌아가 있기도 하므로 지금보다 뒤에 만든 파일도 헌 파일로 본다 */
int rg_preexist(rg_host *h, uint32_t created, int fat, uint32_t now_sec, int initial) {
  uint32_t ps = (uint32_t)h->cfg.preexist_sec;
  if (initial) return 1; /* 시작할 때 이미 있던 이름 */
  if (created) {
    if ((uint64_t)created > (uint64_t)now_sec + 120u) return 1;
    if ((uint64_t)created + ps <= now_sec) return 1;
    if (fat && (uint64_t)created + (ps > 2u ? ps - 2u : 0u) <= now_sec) return 1;
  }
  return 0;
}

int rg_u32_dec(char *d, uint32_t v) {
  char tmp[16];
  int n = 0, i;
  if (v == 0) { d[0] = '0'; d[1] = 0; return 1; }
  while (v) { tmp[n++] = (char)('0' + v % 10u); v /= 10u; }
  for (i = 0; i < n; i++) d[i] = tmp[n - 1 - i];
  d[n] = 0;
  return n;
}

int rg_u64_dec(char *d, uint64_t v) {
  char tmp[24];
  int n = 0, i;
  if (v == 0) { d[0] = '0'; d[1] = 0; return 1; }
  while (v) { tmp[n++] = (char)('0' + (int)(v % 10ULL)); v /= 10ULL; }
  for (i = 0; i < n; i++) d[i] = tmp[n - 1 - i];
  d[n] = 0;
  return n;
}

int rg_app(char *d, int pos, const char *s) {
  while (*s) d[pos++] = *s++;
  d[pos] = 0;
  return pos;
}

int rg_app_u32(char *d, int pos, uint32_t v) {
  char tmp[16];
  int n = rg_u32_dec(tmp, v), i;
  for (i = 0; i < n; i++) d[pos++] = tmp[i];
  d[pos] = 0;
  return pos;
}

int rg_app_u64(char *d, int pos, uint64_t v) {
  char tmp[24];
  int n = rg_u64_dec(tmp, v), i;
  for (i = 0; i < n; i++) d[pos++] = tmp[i];
  d[pos] = 0;
  return pos;
}

uint32_t rg_parse_u32(const wchar_t *s, int *ok) {
  uint32_t v = 0;
  int any = 0;
  while (*s == L' ' || *s == L'\t') s++;
  while (*s >= L'0' && *s <= L'9') { v = v * 10u + (uint32_t)(*s - L'0'); s++; any = 1; }
  *ok = any;
  return v;
}