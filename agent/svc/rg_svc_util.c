#include "rg_svc.h"
#include <windows.h>
#include <shlobj.h>
#include <sddl.h>

static const wchar_t k_sddl_admin[] =
    L"D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;BU)(A;OICI;GRGX;;;WD)";
static const wchar_t k_sddl_incidents[] =
    L"D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGWGX;;;BU)(A;OICI;GRGWGX;;;WD)"
    L"(A;OICIIO;FA;;;CO)";

static size_t slen8(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

int rg_u_w2u(const wchar_t *w, char *out, int cap)
{
  int n;
  if (cap <= 0) return 0;
  n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, NULL, NULL);
  if (n <= 0) { out[0] = 0; return 0; }
  return n - 1;
}

int rg_u_u2w(const char *s, wchar_t *out, int cap)
{
  int n;
  if (cap <= 0) return 0;
  n = MultiByteToWideChar(CP_UTF8, 0, s, -1, out, cap);
  if (n <= 0) { out[0] = 0; return 0; }
  return n - 1;
}

void rg_u_line(const char *s)
{
  DWORD n = 0;
  HANDLE o = GetStdHandle(STD_OUTPUT_HANDLE);
  WriteFile(o, s, (DWORD)slen8(s), &n, NULL);
  WriteFile(o, "\n", 1, &n, NULL);
}

int rg_u_join(wchar_t *out, int cap, const wchar_t *a, const wchar_t *b)
{
  int na = lstrlenW(a), nb = lstrlenW(b);
  int need = na + (na > 0 && a[na - 1] != L'\\' ? 1 : 0) + nb;
  int i = 0;
  if (need + 1 > cap) { if (cap > 0) out[0] = 0; return 0; }
  while (*a) out[i++] = *a++;
  if (na > 0 && a[-1] != L'\\') out[i++] = L'\\';
  while (*b) out[i++] = *b++;
  out[i] = 0;
  return 1;
}

int rg_u_install_dir(wchar_t *out, int cap)
{
  wchar_t pf[MAX_PATH];
  if (SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES, NULL, SHGFP_TYPE_CURRENT, pf) != S_OK) {
    DWORD n = GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return 0;
  }
  return rg_u_join(out, cap, pf, RG_SVC_DIR_NAME);
}

int rg_u_incidents_dir(wchar_t *out, int cap)
{
  wchar_t base[MAX_PATH];
  DWORD n = GetEnvironmentVariableW(L"ALLUSERSPROFILE", base, MAX_PATH);
  if (n == 0 || n >= MAX_PATH) return 0;
  if (!rg_u_join(out, cap, base, RG_SVC_DIR_NAME)) return 0;
  return rg_u_join(out, cap, out, L"incidents");
}

static int make_dir_sddl(const wchar_t *path, const wchar_t *sddl)
{
  PSECURITY_DESCRIPTOR sd = NULL;
  SECURITY_ATTRIBUTES sa;
  BOOL ok;
  DWORD err;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1,
                                                            &sd, NULL)) return 0;
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = sd;
  sa.bInheritHandle = FALSE;
  ok = CreateDirectoryW(path, &sa);
  err = GetLastError();
  LocalFree(sd);
  if (ok || err == ERROR_ALREADY_EXISTS) return 1;
  return 0;
}

int rg_u_ensure_install_dir(void)
{
  wchar_t dir[MAX_PATH];
  if (!rg_u_install_dir(dir, MAX_PATH)) return 0;
  return make_dir_sddl(dir, k_sddl_admin);
}

int rg_u_ensure_incidents(void)
{
  wchar_t base[MAX_PATH];
  wchar_t dir[MAX_PATH];
  DWORD n = GetEnvironmentVariableW(L"ALLUSERSPROFILE", base, MAX_PATH);
  if (n == 0 || n >= MAX_PATH) return 0;
  if (!rg_u_join(dir, MAX_PATH, base, RG_SVC_DIR_NAME)) return 0;
  if (!make_dir_sddl(dir, k_sddl_admin)) return 0;
  if (!rg_u_join(dir, MAX_PATH, dir, L"incidents")) return 0;
  return make_dir_sddl(dir, k_sddl_incidents);
}

static int hexval(unsigned char c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int key_is(const unsigned char *s, size_t n, const char *key)
{
  size_t i = 0;
  while (key[i]) {
    char a, b;
    if (i >= n) return 0;
    a = (char)s[i]; b = key[i];
    if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
    if (a != b) return 0;
    i++;
  }
  return i == n;
}

int rg_u_read_pin_hash(const wchar_t *ini, unsigned char out[32])
{
  HANDLE f;
  LARGE_INTEGER sz;
  DWORD got = 0, cap, i = 0;
  unsigned char *buf;
  int found = 0;
  int in_section = 1;
  f = CreateFileW(ini, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (f == INVALID_HANDLE_VALUE) return 0;
  if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0) {
    CloseHandle(f);
    return 0;
  }
  cap = sz.QuadPart > 65536 ? 65536u : (DWORD)sz.QuadPart;
  buf = (unsigned char *)VirtualAlloc(NULL, cap + 1, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (!buf) { CloseHandle(f); return 0; }
  if (!ReadFile(f, buf, cap, &got, NULL)) got = 0;
  CloseHandle(f);
  buf[got] = 0;
  if (got >= 3 && buf[0] == 0xEF && buf[1] == 0xBB && buf[2] == 0xBF) i = 3;
  while (i < got && !found) {
    DWORD start, end, eq, k;
    while (i < got && (buf[i] == '\r' || buf[i] == '\n')) i++;
    start = i;
    while (i < got && buf[i] != '\r' && buf[i] != '\n') i++;
    end = i;
    while (start < end && (buf[start] == ' ' || buf[start] == '\t')) start++;
    while (end > start && (buf[end - 1] == ' ' || buf[end - 1] == '\t')) end--;
    if (start >= end) continue;
    if (buf[start] == '[') {
      in_section = (end - start == 9) &&
                   (buf[start + 1] == 'r' || buf[start + 1] == 'R') &&
                   (buf[start + 2] == 'a' || buf[start + 2] == 'A') &&
                   (buf[start + 3] == 'n' || buf[start + 3] == 'N') &&
                   (buf[start + 4] == 's' || buf[start + 4] == 'S') &&
                   (buf[start + 5] == 'o' || buf[start + 5] == 'O') &&
                   (buf[start + 6] == 'm' || buf[start + 6] == 'M') &&
                   (buf[start + 7] == 'e' || buf[start + 7] == 'E') &&
                   buf[start + 8] == ']';
      continue;
    }
    if (!in_section) continue;
    eq = start;
    while (eq < end && buf[eq] != '=') eq++;
    if (eq >= end) continue;
    k = eq;
    while (k > start && (buf[k - 1] == ' ' || buf[k - 1] == '\t')) k--;
    if (!key_is(buf + start, k - start, "pin_hash")) continue;
    eq++;
    while (eq < end && (buf[eq] == ' ' || buf[eq] == '\t')) eq++;
    if (end - eq < 64) continue;
    {
      int j, v = 0;
      unsigned char h[32];
      for (j = 0; j < 32; j++) {
        int hi = hexval(buf[eq + j * 2]);
        int lo = hexval(buf[eq + j * 2 + 1]);
        if (hi < 0 || lo < 0) { v = -1; break; }
        h[j] = (unsigned char)((hi << 4) | lo);
      }
      if (v == 0) {
        for (j = 0; j < 32; j++) out[j] = h[j];
        found = 1;
      }
    }
  }
  VirtualFree(buf, 0, MEM_RELEASE);
  return found;
}

int rg_u_is_admin(void)
{
  SC_HANDLE sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
  if (!sc) return 0;
  CloseServiceHandle(sc);
  return 1;
}

int rg_u_vista_plus(void)
{
  OSVERSIONINFOW v;
  v.dwOSVersionInfoSize = sizeof(v);
  if (!GetVersionExW(&v)) return 1;
  return v.dwMajorVersion >= 6;
}

uint64_t rg_u_unix_ms(void)
{
  FILETIME ft;
  uint64_t t;
  GetSystemTimeAsFileTime(&ft);
  t = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
  if (t < 116444736000000000ull) return 0;
  return (t - 116444736000000000ull) / 10000ull;
}

void rg_u_hex8(wchar_t *out, uint32_t v)
{
  static const wchar_t hx[] = L"0123456789abcdef";
  int i;
  for (i = 7; i >= 0; i--) { out[i] = hx[v & 15u]; v >>= 4; }
  out[8] = 0;
}