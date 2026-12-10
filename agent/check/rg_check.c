/* 빠른 점검: USB·폴더를 읽기만 하고 수상한 파일을 알린다 */
#include <windows.h>
#include <stdint.h>
#include "rg_host.h"
#include "rg_magic.h"
#include "rg_note.h"
#include "rg_strings.h"

#define CHK_MAX_PATH 32767
#define CHK_LIST 5
#define CHK_LIST_CH 56
#define CHK_MAX_DEPTH 16384
#define CHK_MAX_FILES 200000u
#define CHK_MAX_MS (10u * 60u * 1000u)
#define CHK_HEAD 1024u
#define CHK_TEXT 16384u
#define CHK_LNK_CAP 65536u

typedef struct {
  HANDLE find;
  DWORD path_len;
  int have;
} chk_frame;

typedef struct {
  chk_frame stack[CHK_MAX_DEPTH];
  wchar_t cur[CHK_MAX_PATH + 1];
  wchar_t path[CHK_MAX_PATH + 1];
  wchar_t path2[CHK_MAX_PATH + 1];
  wchar_t pattern[CHK_MAX_PATH + 3];
  wchar_t target[2048];
  wchar_t tmpw[2048];
  char path8[CHK_MAX_PATH * 3 + 2];
  char out8[CHK_MAX_PATH * 3 + 2];
  unsigned char head[CHK_HEAD];
  unsigned char text[CHK_TEXT];
  unsigned char lnk[CHK_LNK_CAP];
  char line[256];
  wchar_t msg[1024];
  wchar_t list[CHK_LIST * (CHK_LIST_CH + 4) + 8]; /* 창에 보일 수상한 파일 이름 */
} chk_mem;

static chk_mem *g_mem;
static DWORD g_depth, g_cur_len;
static WIN32_FIND_DATAW g_fd;
static DWORD g_files, g_docs, g_bad, g_susp;
static DWORD g_t0;
static int g_limited;
static DWORD g_hits;  /* 수상한 파일 수. 한 파일에 까닭이 여럿이어도 한 번 */
static int g_hit;

#define g_stack (g_mem->stack)
#define g_cur (g_mem->cur)
#define g_path (g_mem->path)
#define g_path2 (g_mem->path2)
#define g_pattern (g_mem->pattern)
#define g_target (g_mem->target)
#define g_tmpw (g_mem->tmpw)
#define g_path8 (g_mem->path8)
#define g_out8 (g_mem->out8)
#define g_head (g_mem->head)
#define g_text (g_mem->text)
#define g_lnk (g_mem->lnk)
#define g_line (g_mem->line)
#define g_msg (g_mem->msg)
#define g_list (g_mem->list)

static const char *const k_doc_ext[] = {
  "zip", "docx", "xlsx", "pptx", "hwpx", "doc", "xls", "ppt", "hwp",
  "pdf", "jpg", "jpeg", "png", "gif", "mp4", "mov", "m4a", "txt",
  "csv", "rtf", "xml", "html", "htm", "bmp", "dbf", "mdb", "accdb",
  "dwg", "psd", "cell", "show", "odt", "7z", "rar", "mp3", "avi",
  "wav", "tif", "eml", "pst"
};
static const char *const k_magic_doc_ext[] = {
  "zip", "docx", "xlsx", "pptx", "hwpx", "doc", "xls", "ppt", "hwp",
  "pdf", "jpg", "jpeg", "png", "gif", "mp4", "mov", "m4a"
};
static const char *const k_exec_ext[] = {
  "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse",
  "wsf", "hta", "ps1", "msi", "cpl"
};
static const char *const k_bad_lnk[] = {
  "cmd", "powershell", "wscript", "mshta", "rundll32", "%comspec%"
};

static wchar_t lower_w(wchar_t c)
{
  if (c >= L'A' && c <= L'Z') return (wchar_t)(c + (L'a' - L'A'));
  return c;
}

static int ext_eq(const wchar_t *ext, DWORD len, const char *s)
{
  DWORD i = 0;
  while (s[i]) {
    if (i >= len) return 0;
    if (lower_w(ext[i]) != (wchar_t)(unsigned char)s[i]) return 0;
    i++;
  }
  return i == len;
}

static int ext_in(const wchar_t *ext, DWORD len, const char *const *tab, int n)
{
  int i;
  for (i = 0; i < n; i++) if (ext_eq(ext, len, tab[i])) return 1;
  return 0;
}

static int name_eq(const wchar_t *name, const char *s)
{
  DWORD i = 0;
  for (;;) {
    wchar_t c = name[i];
    if (c == 0 && s[i] == 0) return 1;
    if (c == 0 || s[i] == 0) return 0;
    if (lower_w(c) != (wchar_t)(unsigned char)s[i]) return 0;
    i++;
  }
}

/* 마지막 점 뒤를 확장자로 본다. 맨 앞 점만 있는 이름은 확장자가 없다 */
static const wchar_t *ext_of(const wchar_t *name, DWORD *len)
{
  const wchar_t *last = NULL;
  const wchar_t *p = name;
  while (*p) {
    if (*p == L'.') last = p;
    p++;
  }
  if (!last || last == name || last[1] == 0) return NULL;
  *len = (DWORD)(p - last - 1);
  return last + 1;
}

static int is_doc_ext(const wchar_t *ext, DWORD len)
{
  return ext_in(ext, len, k_doc_ext, (int)(sizeof(k_doc_ext) / sizeof(k_doc_ext[0])));
}

static int is_magic_doc_ext(const wchar_t *ext, DWORD len)
{
  return ext_in(ext, len, k_magic_doc_ext,
                (int)(sizeof(k_magic_doc_ext) / sizeof(k_magic_doc_ext[0])));
}

static int is_exec_ext(const wchar_t *ext, DWORD len)
{
  return ext_in(ext, len, k_exec_ext, (int)(sizeof(k_exec_ext) / sizeof(k_exec_ext[0])));
}

static int is_text_ext(const wchar_t *ext, DWORD len)
{
  return ext_eq(ext, len, "txt") || ext_eq(ext, len, "html") ||
         ext_eq(ext, len, "htm") || ext_eq(ext, len, "rtf");
}

static int has_rlo(const wchar_t *name)
{
  while (*name) {
    if (*name == (wchar_t)0x202E) return 1;
    name++;
  }
  return 0;
}

static int has_spaces(const wchar_t *name)
{
  const wchar_t *last = NULL;
  const wchar_t *p = name;
  int n = 0;
  while (*p) {
    if (*p == L'.') last = p;
    p++;
  }
  if (!last || last == name || last[1] == 0) return 0;
  p = last;
  while (p > name && p[-1] == L' ') {
    n++;
    p--;
  }
  return n >= 5;
}

/* 문서 확장자 바로 뒤에 실행 확장자가 온 이름 */
static int has_double_ext(const wchar_t *name)
{
  const wchar_t *p = name;
  const wchar_t *last = NULL;
  const wchar_t *prev = NULL;
  const wchar_t *ext1;
  const wchar_t *ext2;
  DWORD len1, len2;
  while (*p) {
    if (*p == L'.') {
      prev = last;
      last = p;
    }
    p++;
  }
  if (!last || !prev || prev == name || last[1] == 0) return 0;
  ext2 = last + 1;
  len2 = (DWORD)(p - ext2);
  if (len2 < 1 || len2 > 16 || !is_exec_ext(ext2, len2)) return 0;
  ext1 = prev + 1;
  len1 = (DWORD)(last - ext1);
  if (len1 == 0 || !is_doc_ext(ext1, len1)) return 0;
  return 1;
}

static void out_raw(const char *s)
{
  DWORD n = 0;
  HANDLE o = GetStdHandle(STD_OUTPUT_HANDLE);
  WriteFile(o, s, (DWORD)lstrlenA(s), &n, NULL);
}

static int to_utf8(const wchar_t *path, char *buf, int cap)
{
  int n = WideCharToMultiByte(CP_UTF8, 0, path, -1, buf, cap, NULL, NULL);
  if (n <= 0) {
    buf[0] = 0;
    return 0;
  }
  return n;
}

static void out_path(const wchar_t *path)
{
  const char *s = g_out8;
  if (!to_utf8(path, g_out8, (int)sizeof(g_out8))) return;
  if (path[0] == L'\\' && path[1] == L'\\' && path[2] == L'?' &&
      path[3] == L'\\') {
    if ((path[4] == L'U' || path[4] == L'u') &&
        (path[5] == L'N' || path[5] == L'n') &&
        (path[6] == L'C' || path[6] == L'c') && path[7] == L'\\') {
      out_raw("\\\\");
      s = g_out8 + 8;
    } else {
      s = g_out8 + 4;
    }
  }
  out_raw(s);
}

/* 창에는 앞의 몇 개만, 길면 뒤쪽만 보인다 */
static void remember(const wchar_t *path)
{
  wchar_t *o = g_list + lstrlenW(g_list);
  int n, i;
  if (g_hit) return;
  g_hit = 1;
  if (++g_hits > CHK_LIST) {
    if (g_hits == CHK_LIST + 1) lstrcpyW(o, L"\n\x2026");
    return;
  }
  if (path[0] == L'\\' && path[1] == L'\\' && path[2] == L'?' && path[3] == L'\\') path += 4;
  n = lstrlenW(path);
  *o++ = L'\n';
  if (n > CHK_LIST_CH) { *o++ = 0x2026; path += n - CHK_LIST_CH; n = CHK_LIST_CH; }
  for (i = 0; i < n; i++) o[i] = path[i] < 0x20 || path[i] == 0x202E ? L'?' : path[i];
  o[n] = 0;
}

static void finding(const char *kind, const wchar_t *path)
{
  remember(path);
  out_raw("RG CHECK ");
  out_raw(kind);
  out_raw(" ");
  out_path(path);
  out_raw("\n");
}

static void make_child(wchar_t *out, const wchar_t *dir, const wchar_t *name,
                       DWORD name_len)
{
  DWORD n = (DWORD)lstrlenW(dir);
  if (n + name_len + 2 > CHK_MAX_PATH + 1) {
    out[0] = 0;
    return;
  }
  memcpy(out, dir, (size_t)n * sizeof(wchar_t));
  if (n == 0 || out[n - 1] != L'\\') out[n++] = L'\\';
  memcpy(out + n, name, (size_t)name_len * sizeof(wchar_t));
  out[n + name_len] = 0;
}

static void make_pattern(const wchar_t *dir, wchar_t *out)
{
  DWORD n = (DWORD)lstrlenW(dir);
  memcpy(out, dir, (size_t)n * sizeof(wchar_t));
  if (n == 0 || out[n - 1] != L'\\') out[n++] = L'\\';
  out[n++] = L'*';
  out[n] = 0;
}

static int read_file(const wchar_t *path, unsigned char *buf, DWORD cap,
                     DWORD *got)
{
  HANDLE h = CreateFileW(path, GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  BOOL ok;
  if (h == INVALID_HANDLE_VALUE) return 0;
  *got = 0;
  ok = ReadFile(h, buf, cap, got, NULL);
  CloseHandle(h);
  return ok ? 1 : 0;
}

static uint32_t rd32(const unsigned char *b, size_t o)
{
  return (uint32_t)b[o] | ((uint32_t)b[o + 1] << 8) |
         ((uint32_t)b[o + 2] << 16) | ((uint32_t)b[o + 3] << 24);
}

static unsigned rd16(const unsigned char *b, size_t o)
{
  return (unsigned)b[o] | ((unsigned)b[o + 1] << 8);
}

static DWORD read_wstr(wchar_t *dst, DWORD cap, const unsigned char *b,
                       size_t off, size_t limit)
{
  DWORD n = 0;
  while (off + 1 < limit && n + 1 < cap) {
    wchar_t c = (wchar_t)rd16(b, off);
    off += 2;
    if (!c) break;
    dst[n++] = c;
  }
  dst[n] = 0;
  return n;
}

static DWORD read_astr(wchar_t *dst, DWORD cap, const unsigned char *b,
                       size_t off, size_t limit)
{
  size_t start = off;
  int k;
  while (off < limit && b[off]) off++;
  k = MultiByteToWideChar(CP_ACP, 0, (const char *)b + start, (int)(off - start),
                          dst, (int)cap - 1);
  if (k < 0) k = 0;
  dst[k] = 0;
  return (DWORD)k;
}

static void store_string(wchar_t *dst, DWORD cap, const unsigned char *b,
                         size_t off, unsigned cnt, int unicode)
{
  if (unicode) {
    DWORD i, n = cnt < cap - 1 ? cnt : cap - 1;
    for (i = 0; i < n; i++) dst[i] = (wchar_t)rd16(b, off + (size_t)i * 2);
    dst[n] = 0;
  } else {
    int k = MultiByteToWideChar(CP_ACP, 0, (const char *)b + off, (int)cnt,
                                dst, (int)cap - 1);
    if (k < 0) k = 0;
    dst[k] = 0;
  }
}

static int danger_target(const wchar_t *target)
{
  const wchar_t *base = target;
  const wchar_t *p = target;
  int i;
  while (*p) {
    if (*p == L'\\' || *p == L'/') base = p + 1;
    p++;
  }
  while (p > base && (p[-1] == L' ' || p[-1] == L'\t' || p[-1] == L'"')) p--;
  for (i = 0; i < (int)(sizeof(k_bad_lnk) / sizeof(k_bad_lnk[0])); i++) {
    const char *s = k_bad_lnk[i];
    DWORD j = 0;
    while (s[j]) {
      if (base + j >= p) break;
      if (lower_w(base[j]) != (wchar_t)(unsigned char)s[j]) break;
      j++;
    }
    if (!s[j] && (base + j == p || base[j] == L'.')) return 1;
  }
  return 0;
}

/* 바로 가기에서 헤더·문자열·링크 대상 정보만 본다 */
static int lnk_danger(const unsigned char *b, size_t n)
{
  uint32_t flags;
  size_t off = 76;
  wchar_t rel[1024];
  wchar_t work[1024];
  wchar_t args[1024];
  int have_rel = 0, have_work = 0;
  int unicode, i;
  static const uint32_t bits[5] = { 0x04u, 0x08u, 0x10u, 0x20u, 0x40u };

  if (n < 76 || rd32(b, 0) != 0x4Cu) return 0;
  flags = rd32(b, 20);
  unicode = (flags & 0x80u) != 0;
  if (flags & 0x01u) {
    unsigned skip;
    if (off + 2 > n) return 0;
    skip = rd16(b, off);
    off += 2 + (size_t)skip;
    if (off > n) return 0;
  }
  rel[0] = work[0] = args[0] = 0;
  for (i = 0; i < 5; i++) {
    unsigned cnt;
    size_t bytes;
    if (!(flags & bits[i])) continue;
    if (off + 2 > n) return 0;
    cnt = rd16(b, off);
    off += 2;
    bytes = (size_t)cnt * (unicode ? 2u : 1u);
    if (off + bytes > n) return 0;
    if (i == 1) {
      store_string(rel, 1024, b, off, cnt, unicode);
      have_rel = 1;
    } else if (i == 2) {
      store_string(work, 1024, b, off, cnt, unicode);
      have_work = 1;
    } else if (i == 3) {
      store_string(args, 1024, b, off, cnt, unicode);
    }
    off += bytes;
  }

  g_target[0] = 0;
  if (flags & 0x02u) {
    uint32_t li_size, li_hdr, li_flags, local, suffix, local_u = 0, suffix_u = 0;
    if (off + 12 <= n) {
      li_size = rd32(b, off);
      li_hdr = rd32(b, off + 4);
      li_flags = rd32(b, off + 8);
      if (li_size >= 0x1Cu && li_hdr >= 0x1Cu && li_hdr <= li_size &&
          (size_t)li_size <= n - off) {
        local = rd32(b, off + 16);
        suffix = rd32(b, off + 24);
        if (li_hdr >= 0x24u && off + 36 <= n) {
          local_u = rd32(b, off + 28);
          suffix_u = rd32(b, off + 32);
        }
        if (li_flags & 1u) {
          DWORD tn = 0;
          if (local_u && local_u < li_size)
            tn = read_wstr(g_target, 2048, b, off + local_u, off + li_size);
          else if (local && local < li_size)
            tn = read_astr(g_target, 2048, b, off + local, off + li_size);
          if (suffix_u && suffix_u < li_size)
            read_wstr(g_tmpw, 2048, b, off + suffix_u, off + li_size);
          else if (suffix && suffix < li_size)
            read_astr(g_tmpw, 2048, b, off + suffix, off + li_size);
          else
            g_tmpw[0] = 0;
          if (tn + lstrlenW(g_tmpw) < 2048) {
            DWORD sl = (DWORD)lstrlenW(g_tmpw);
            memcpy(g_target + tn, g_tmpw, ((size_t)sl + 1) * sizeof(wchar_t));
          }
        }
      }
    }
  }
  if (!g_target[0] && have_rel) lstrcpynW(g_target, rel, 2048);
  if (!g_target[0] && have_work) lstrcpynW(g_target, work, 2048);
  return g_target[0] ? danger_target(g_target) : 0;
}

static int lnk_bad(const wchar_t *path, const wchar_t *dir,
                   const wchar_t *name)
{
  const wchar_t *dot = NULL;
  const wchar_t *p = name;
  DWORD got = 0;
  DWORD attrs;

  while (*p) {
    if (*p == L'.') dot = p;
    p++;
  }
  if (dot && dot != name) {
    make_child(g_path2, dir, name, (DWORD)(dot - name));
    attrs = GetFileAttributesW(g_path2);
    if (attrs != INVALID_FILE_ATTRIBUTES &&
        (attrs & FILE_ATTRIBUTE_DIRECTORY) &&
        (attrs & FILE_ATTRIBUTE_HIDDEN)) return 1;
  }
  make_child(g_path2, dir, name, (DWORD)lstrlenW(name));
  attrs = GetFileAttributesW(g_path2);
  if (attrs != INVALID_FILE_ATTRIBUTES &&
      (attrs & FILE_ATTRIBUTE_DIRECTORY) &&
      (attrs & FILE_ATTRIBUTE_HIDDEN)) return 1;
  if (!read_file(path, g_lnk, CHK_LNK_CAP, &got)) return 0;
  return lnk_danger(g_lnk, got);
}

static void process_file(int is_root)
{
  const wchar_t *name = g_fd.cFileName;
  const wchar_t *ext;
  DWORD elen = 0;
  int doc = 0;
  int text = 0;
  int exec = 0;

  make_child(g_path, g_cur, name, (DWORD)lstrlenW(name));
  if (!g_path[0]) return;
  ext = ext_of(name, &elen);
  if (ext) {
    doc = is_doc_ext(ext, elen);
    text = is_text_ext(ext, elen);
    exec = is_exec_ext(ext, elen);
  } else {
    text = 1;
  }
  g_files++;
  if (doc) g_docs++;

  if (is_root && name_eq(name, "autorun.inf")) {
    finding("autorun", g_path);
    g_susp++;
  }
  if (exec && (g_fd.dwFileAttributes &
               (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))) {
    finding("hidden_exe", g_path);
    g_susp++;
  }
  if (exec && has_double_ext(name)) {
    finding("double_ext", g_path);
    g_susp++;
  }
  if (has_spaces(name)) {
    finding("spaces", g_path);
    g_susp++;
  }
  if (has_rlo(name)) {
    finding("rlo", g_path);
    g_susp++;
  }

  to_utf8(g_path, g_path8, (int)sizeof(g_path8));
  if (doc && ext && is_magic_doc_ext(ext, elen)) {
    DWORD got = 0;
    if (read_file(g_path, g_head, CHK_HEAD, &got) &&
        rg_ext_mismatch(g_path8, g_head, got) == 1) {
      finding("damaged", g_path);
      g_bad++;
      g_susp++;
    }
  }
  if (text && g_fd.nFileSizeHigh == 0 && g_fd.nFileSizeLow <= CHK_TEXT) {
    DWORD got = 0;
    if (read_file(g_path, g_text, CHK_TEXT, &got) &&
        rg_note_score(g_path8, g_text, got) >= 70) {
      finding("note", g_path);
      g_susp++;
    }
  }
  if (is_root && ext && ext_eq(ext, elen, "lnk") && lnk_bad(g_path, g_cur, name)) {
    finding("lnk", g_path);
    g_susp++;
  }
}

static void try_descend(const wchar_t *path)
{
  DWORD len = (DWORD)lstrlenW(path);
  HANDLE h;
  if (g_depth >= CHK_MAX_DEPTH || len + 3 > CHK_MAX_PATH + 1) return;
  make_pattern(path, g_pattern);
  h = FindFirstFileW(g_pattern, &g_fd);
  if (h == INVALID_HANDLE_VALUE) return;
  memcpy(g_cur, path, ((size_t)len + 1) * sizeof(wchar_t));
  g_cur_len = len;
  g_stack[g_depth].find = h;
  g_stack[g_depth].path_len = len;
  g_stack[g_depth].have = 1;
  g_depth++;
}

static void process_entry(void)
{
  DWORD attr = g_fd.dwFileAttributes;
  const wchar_t *name = g_fd.cFileName;

  g_hit = 0;
  if (name[0] == L'.' &&
      (name[1] == 0 || (name[1] == L'.' && name[2] == 0))) return;
  if (attr & FILE_ATTRIBUTE_REPARSE_POINT) return;
  if (attr & FILE_ATTRIBUTE_DIRECTORY) {
    make_child(g_path, g_cur, name, (DWORD)lstrlenW(name));
    if (!g_path[0]) return;
    if (has_rlo(name)) {
      finding("rlo", g_path);
      g_susp++;
    }
    try_descend(g_path);
  } else {
    process_file(g_depth == 1);
  }
}

static void walk(void)
{
  while (g_depth > 0) {
    chk_frame *f = &g_stack[g_depth - 1];
    if (f->have) {
      if (g_files >= CHK_MAX_FILES || GetTickCount() - g_t0 >= CHK_MAX_MS) {
        g_limited = 1;
        break;
      }
      f->have = 0;
      process_entry();
      continue;
    }
    if (f->find != INVALID_HANDLE_VALUE && FindNextFileW(f->find, &g_fd)) {
      f->have = 1;
      continue;
    }
    if (f->find != INVALID_HANDLE_VALUE) FindClose(f->find);
    g_depth--;
    if (g_depth > 0) {
      g_cur_len = g_stack[g_depth - 1].path_len;
      g_cur[g_cur_len] = 0;
    }
  }
  while (g_depth > 0) {
    g_depth--;
    if (g_stack[g_depth].find != INVALID_HANDLE_VALUE)
      FindClose(g_stack[g_depth].find);
  }
}

static int make_long_path(const wchar_t *in, wchar_t *out)
{
  wchar_t tmp[CHK_MAX_PATH + 1];
  DWORD n, i;

  if (in[0] == L'\\' && in[1] == L'\\' &&
      (in[2] == L'?' || in[2] == L'.') && in[3] == L'\\') {
    n = (DWORD)lstrlenW(in);
    if (n == 0 || n > CHK_MAX_PATH) return 0;
    memcpy(out, in, ((size_t)n + 1) * sizeof(wchar_t));
    return 1;
  }
  n = GetFullPathNameW(in, CHK_MAX_PATH + 1, tmp, NULL);
  if (n == 0 || n > CHK_MAX_PATH) return 0;
  for (i = 0; i < n; i++) if (tmp[i] == L'/') tmp[i] = L'\\';
  if (tmp[0] == L'\\' && tmp[1] == L'\\' &&
      (tmp[2] == L'?' || tmp[2] == L'.') && tmp[3] == L'\\') {
    memcpy(out, tmp, ((size_t)n + 1) * sizeof(wchar_t));
    return 1;
  }
  if (tmp[0] == L'\\' && tmp[1] == L'\\') {
    static const wchar_t unc[] = L"\\\\?\\UNC\\";
    if (n + 6 > CHK_MAX_PATH) return 0;
    memcpy(out, unc, sizeof(unc) - sizeof(wchar_t));
    memcpy(out + 8, tmp + 2, ((size_t)n - 2 + 1) * sizeof(wchar_t));
  } else {
    if (n + 4 > CHK_MAX_PATH) return 0;
    memcpy(out, L"\\\\?\\", 4 * sizeof(wchar_t));
    memcpy(out + 4, tmp, ((size_t)n + 1) * sizeof(wchar_t));
  }
  return 1;
}

static int open_root(const wchar_t *root)
{
  DWORD attr = GetFileAttributesW(root);
  HANDLE h;
  if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) return -1;
  make_pattern(root, g_pattern);
  h = FindFirstFileW(g_pattern, &g_fd);
  if (h == INVALID_HANDLE_VALUE) {
    DWORD e = GetLastError();
    if (e == ERROR_FILE_NOT_FOUND || e == ERROR_NO_MORE_FILES) return 0;
    return -1;
  }
  g_cur_len = (DWORD)lstrlenW(root);
  memcpy(g_cur, root, ((size_t)g_cur_len + 1) * sizeof(wchar_t));
  g_stack[0].find = h;
  g_stack[0].path_len = g_cur_len;
  g_stack[0].have = 1;
  g_depth = 1;
  return 1;
}

static void show_result(void)
{
  int en = PRIMARYLANGID(GetUserDefaultLangID()) != LANG_KOREAN;
  if (g_bad >= 3 && (int)g_bad * 100 >= (int)g_docs * 20)
    wsprintfW(g_msg, rg_str(RGS_CHK_DAMAGED, en), (int)g_docs, (int)g_bad);
  else if (g_hits)
    wsprintfW(g_msg, rg_str(RGS_CHK_FOUND, en), (int)g_files, (int)g_hits);
  else
    wsprintfW(g_msg, rg_str(RGS_CHK_CLEAN, en), (int)g_files);
  if (g_hits) {
    lstrcatW(g_msg, L"\n");
    lstrcatW(g_msg, g_list);
  }
  MessageBoxW(NULL, g_msg, rg_str(RGS_APP_NAME, en), MB_OK | (g_hits ? MB_ICONWARNING : MB_ICONINFORMATION));
}

int rg_check_cli(int argc, wchar_t **argv, int *exit_code)
{
  int i, at = -1;
  int quiet = 0;
  const wchar_t *folder = NULL;
  wchar_t root[CHK_MAX_PATH + 1];
  int opened;

  for (i = 1; i < argc; i++) {
    if (lstrcmpW(argv[i], L"--quiet") == 0) quiet = 1;
    if (at < 0 && lstrcmpW(argv[i], L"--check") == 0) at = i;
  }
  if (at < 0) return 0;
  for (i = at + 1; i < argc; i++) {
    if (lstrcmpW(argv[i], L"--quiet") == 0) continue;
    if (argv[i][0] == L'-' && argv[i][1] == L'-') {
      out_raw("RG CHECK usage\n");
      *exit_code = 2;
      return 1;
    }
    else if (!folder) folder = argv[i];
    else {
      out_raw("RG CHECK usage\n");
      *exit_code = 2;
      return 1;
    }
  }
  if (!folder) {
    out_raw("RG CHECK usage\n");
    *exit_code = 2;
    return 1;
  }
  if (!make_long_path(folder, root)) {
    out_raw("RG CHECK error\n");
    *exit_code = 3;
    return 1;
  }
  g_mem = (chk_mem *)VirtualAlloc(NULL, sizeof(chk_mem),
                                  MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (!g_mem) {
    out_raw("RG CHECK error\n");
    *exit_code = 3;
    return 1;
  }
  g_t0 = GetTickCount();
  opened = open_root(root);
  if (opened < 0) {
    out_raw("RG CHECK error ");
    out_path(root);
    out_raw("\n");
    VirtualFree(g_mem, 0, MEM_RELEASE);
    g_mem = NULL;
    *exit_code = 3;
    return 1;
  }
  if (opened > 0) walk();
  if (g_limited) out_raw("RG CHECK limit\n");
  wsprintfA(g_line, "RG CHECK done files=%d docs=%d bad=%d suspicious=%d",
            (int)g_files, (int)g_docs, (int)g_bad, (int)g_susp);
  out_raw(g_line);
  out_raw("\n");
  if (!quiet) show_result();
  VirtualFree(g_mem, 0, MEM_RELEASE);
  g_mem = NULL;
  *exit_code = g_susp ? 1 : 0;
  return 1;
}