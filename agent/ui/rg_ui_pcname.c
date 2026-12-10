#include "rg_ui_int.h"

/* 시연 프로그램은 이 파일 대신 고정 이름을 쓴다 */
void rg_ui_pcname(wchar_t *out, DWORD cap) {
  if (!GetComputerNameW(out, &cap)) lstrcpynW(out, L"?", 2);
}
