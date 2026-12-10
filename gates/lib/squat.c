/* 에이전트의 이름표만 먼저 차지하고 있는 다른 프로그램 흉내 */
#include <windows.h>
int main(void) {
  wchar_t name[80];
  DWORD s = 0;
  ProcessIdToSessionId(GetCurrentProcessId(), &s);
  wsprintfW(name, L"Global\\RansomeAgent-%u", (unsigned)s);
  if (!CreateMutexW(NULL, FALSE, name)) return 1;
  Sleep(25000);
  return 0;
}
