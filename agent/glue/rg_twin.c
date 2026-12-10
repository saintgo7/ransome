#include "rg_twin.h"
#include <tlhelp32.h>

int rg_twin_running(DWORD session) {
  PROCESSENTRY32W pe;
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  DWORD self = GetCurrentProcessId(), services = 0, s;
  int pass, found = 0;
  if (snap == INVALID_HANDLE_VALUE) return 1; /* 알 수 없으면 이름표를 믿는다 */
  for (pass = 0; pass < 2 && !found; pass++) {
    pe.dwSize = sizeof pe;
    if (!Process32FirstW(snap, &pe)) { found = 1; break; }
    do {
      if (pass == 0) {
        if (lstrcmpiW(pe.szExeFile, L"services.exe") == 0) services = pe.th32ProcessID;
      } else if (pe.th32ProcessID != self && lstrcmpiW(pe.szExeFile, L"rgagent.exe") == 0 &&
                 (!services || pe.th32ParentProcessID != services) && /* XP 에서는 감시 서비스도 같은 세션에 있다 */
                 ProcessIdToSessionId(pe.th32ProcessID, &s) && s == session) found = 1;
    } while (!found && Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
  return found;
}
