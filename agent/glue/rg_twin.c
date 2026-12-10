#include "rg_twin.h"
#include <psapi.h>
#include <tlhelp32.h>

/* 이름만 rgagent.exe 로 바꾼 프로그램에 속지 않게 실행 파일의 경로까지 견준다. 열어 볼 수 없으면 우리 것이 아닌 것으로 본다 */
static int same_file(DWORD pid) {
  wchar_t mine[MAX_PATH], its[MAX_PATH];
  DWORD n = 0;
  HANDLE p = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
  if (!p) return 0;
  n = GetModuleFileNameExW(p, NULL, its, MAX_PATH);
  CloseHandle(p);
  if (!n || n >= MAX_PATH) return 0;
  n = GetModuleFileNameW(NULL, mine, MAX_PATH);
  return n && n < MAX_PATH && lstrcmpiW(mine, its) == 0;
}

int rg_twin_running(DWORD session, int how) {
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
                 (how == RG_TWIN_ANYWHERE || (ProcessIdToSessionId(pe.th32ProcessID, &s) && s == session)) &&
                 (how != RG_TWIN_SAME_FILE || same_file(pe.th32ProcessID))) found = 1;
    } while (!found && Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
  return found;
}
