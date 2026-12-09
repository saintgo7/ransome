/* 표준 런타임 없이 뜨는 시작 코드. 컴파일러가 스스로 부르는 메모리 함수도 여기서 준다. */
#include <windows.h>
#include <shellapi.h>
#include "rg_host.h"

void *memset(void *d, int c, size_t n) { unsigned char *p = d; while (n--) *p++ = (unsigned char)c; return d; }
void *memcpy(void *d, const void *s, size_t n) { unsigned char *p = d; const unsigned char *q = s; while (n--) *p++ = *q++; return d; }
void *memmove(void *d, const void *s, size_t n) {
  unsigned char *p = d; const unsigned char *q = s;
  if (p < q) { while (n--) *p++ = *q++; } else { while (n--) p[n] = q[n]; }
  return d;
}
int memcmp(const void *a, const void *b, size_t n) {
  const unsigned char *p = a, *q = b;
  for (; n--; p++, q++) if (*p != *q) return *p < *q ? -1 : 1;
  return 0;
}
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
size_t wcslen(const wchar_t *s) { size_t n = 0; while (s[n]) n++; return n; }

char *strchr(const char *s, int c) { for (;; s++) { if (*s == (char)c) return (char *)s; if (!*s) return NULL; } }

void WINAPI rg_entry(void);
void WINAPI rg_entry(void) {
  int argc = 0;
  wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
  SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
  ExitProcess(argv ? (UINT)rg_main(argc, argv) : 99u);
}
