/* 설치·제거·감시 서비스. 창을 띄우지 않고도 모든 일을 할 수 있다. */
#include "rg_twin.h"
#include "rg_svc.h"
#include <windows.h>
#include "rg_host.h"
#include "rg_strings.h"
#include "rg_sha256.h"
#include <shellapi.h>
#include <shlobj.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <wtsapi32.h>
#include <userenv.h>

#define RG_STEP_DIR 1
#define RG_STEP_COPY 2
#define RG_STEP_INI 3
#define RG_STEP_INCIDENTS 4
#define RG_STEP_RUN 5
#define RG_STEP_SERVICE 6
#define RG_STEP_START 7

static wchar_t g_self[MAX_PATH];
static SERVICE_STATUS_HANDLE g_ssh;
static SERVICE_STATUS g_ss;
static HANDLE g_stop_event;
static DWORD g_missing;
static DWORD g_starts[10];
static int g_nstarts;
static int g_start_slot;

static wchar_t *cpw(wchar_t *d, const wchar_t *s)
{
  while ((*d++ = *s++) != 0) {}
  return d - 1;
}

static void msg_box(const wchar_t *text, int quiet)
{
  if (!quiet && text) MessageBoxW(NULL, text, rg_str(RGS_APP_NAME, 0),
                                  MB_OK | MB_ICONINFORMATION);
}

static void set_status(DWORD state, DWORD err, DWORD hint)
{
  g_ss.dwCurrentState = state;
  g_ss.dwWin32ExitCode = err;
  g_ss.dwWaitHint = hint;
  if (g_ssh) SetServiceStatus(g_ssh, &g_ss);
}

static int launch_as_console_user(const wchar_t *exe, const wchar_t *args)
{
  DWORD session = WTSGetActiveConsoleSessionId();
  HANDLE user = NULL, dup = NULL;
  LPVOID env = NULL;
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  wchar_t cmd[MAX_PATH + 64];
  BOOL ok = FALSE;
  int n;
  if (session == 0xFFFFFFFFu) return 0;
  if (!WTSQueryUserToken(session, &user)) return 0;
  if (!DuplicateTokenEx(user, MAXIMUM_ALLOWED, NULL, SecurityImpersonation,
                        TokenPrimary, &dup)) goto done;
  if (!CreateEnvironmentBlock(&env, dup, FALSE)) goto done;
  n = lstrlenW(exe);
  if (n + lstrlenW(args) + 8 >= (int)(sizeof(cmd) / sizeof(cmd[0]))) goto done;
  cmd[0] = L'"';
  cpw(cmd + 1, exe);
  cmd[n + 1] = L'"';
  cmd[n + 2] = L' ';
  cpw(cmd + n + 3, args);
  rg_u_zero(&si, sizeof(si));
  si.cb = sizeof(si);
  si.lpDesktop = L"winsta0\\default";
  if (!CreateProcessAsUserW(dup, exe, cmd, NULL, NULL, FALSE,
                            CREATE_UNICODE_ENVIRONMENT, env, NULL, &si, &pi)) goto done;
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  ok = TRUE;
done:
  if (env) DestroyEnvironmentBlock(env);
  if (dup) CloseHandle(dup);
  if (user) CloseHandle(user);
  return ok ? 1 : 0;
}

static int rate_allow(void)
{
  DWORD now = GetTickCount();
  int i, recent = 0;
  for (i = 0; i < g_nstarts; i++)
    if ((int32_t)(now - g_starts[i]) < 3600000) recent++;
  if (recent >= 10) return 0;
  g_starts[g_start_slot] = now;
  g_start_slot = (g_start_slot + 1) % 10;
  if (g_nstarts < 10) g_nstarts++;
  return 1;
}

static void watchdog_tick(void)
{
  DWORD session = WTSGetActiveConsoleSessionId();
  HANDLE mutex, user;
  wchar_t name[80];
  if (session == 0xFFFFFFFFu) { g_missing = 0; return; }
  wsprintfW(name, L"Global\\RansomeAgent-%lu", (unsigned long)session);
  mutex = OpenMutexW(SYNCHRONIZE, FALSE, name);
  if (mutex) {
    CloseHandle(mutex);
    if (rg_twin_running(session, RG_TWIN_SAME_FILE)) { g_missing = 0; return; }
  }
  if (!WTSQueryUserToken(session, &user)) { g_missing = 0; return; }
  CloseHandle(user);
  g_missing++;
  if (g_missing < 2) return;
  g_missing = 0;
  if (!rate_allow()) return;
  launch_as_console_user(g_self, L"--resident --restarted");
}

static DWORD WINAPI service_ctrl(DWORD ctrl, DWORD type, void *data, void *ctx)
{
  (void)type; (void)data; (void)ctx;
  if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
    if (g_ss.dwCurrentState == SERVICE_STOPPED ||
        g_ss.dwCurrentState == SERVICE_STOP_PENDING) return NO_ERROR;
    g_ss.dwControlsAccepted = 0;
    set_status(SERVICE_STOP_PENDING, NO_ERROR, 2000);
    if (g_stop_event) SetEvent(g_stop_event);
  } else if (ctrl == SERVICE_CONTROL_INTERROGATE) {
    if (g_ssh) SetServiceStatus(g_ssh, &g_ss);
  }
  return NO_ERROR;
}

static void WINAPI service_main(DWORD argc, wchar_t **argv)
{
  int first = 1;
  (void)argc;
  (void)argv;
  g_ssh = RegisterServiceCtrlHandlerExW(RG_SVC_NAME, service_ctrl, NULL);
  if (!g_ssh) return;
  g_ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  g_ss.dwServiceSpecificExitCode = 0;
  g_ss.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
  set_status(SERVICE_START_PENDING, NO_ERROR, 3000);
  g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (!g_stop_event) { set_status(SERVICE_STOPPED, GetLastError(), 0); return; }
  rg_u_priv(L"SeTcbPrivilege", 1);
  rg_u_priv(L"SeAssignPrimaryTokenPrivilege", 1);
  rg_u_priv(L"SeIncreaseQuotaPrivilege", 1);
  set_status(SERVICE_RUNNING, NO_ERROR, 0);
  /* 첫 확인은 1초 뒤. 여기서 한 번 비어 있으면 다음 확인(5초 뒤)에 띄운다. */
  while (WaitForSingleObject(g_stop_event, first ? 1000 : 5000) == WAIT_TIMEOUT) {
    first = 0;
    watchdog_tick();
  }
  set_status(SERVICE_STOPPED, NO_ERROR, 0);
  CloseHandle(g_stop_event);
  g_stop_event = NULL;
}

static int run_service(void)
{
  SERVICE_TABLE_ENTRYW table[2];
  table[0].lpServiceName = RG_SVC_NAME;
  table[0].lpServiceProc = service_main;
  table[1].lpServiceName = NULL;
  table[1].lpServiceProc = NULL;
  if (!StartServiceCtrlDispatcherW(table)) {
    rg_u_line("RG ERROR service");
    return 1;
  }
  return 0;
}

static int stop_service(void)
{
  SC_HANDLE sc, svc;
  SERVICE_STATUS st;
  DWORD waited = 0;
  int stopped = 1;
  sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
  if (!sc) return 0;
  svc = OpenServiceW(sc, RG_SVC_NAME, SERVICE_STOP | SERVICE_QUERY_STATUS);
  if (!svc) {
    DWORD e = GetLastError();
    CloseServiceHandle(sc);
    return e == ERROR_SERVICE_DOES_NOT_EXIST;
  }
  if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
    if (!ControlService(svc, SERVICE_CONTROL_STOP, &st) &&
        GetLastError() != ERROR_SERVICE_NOT_ACTIVE) stopped = 0;
    while (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
      if (waited >= 10000) { stopped = 0; break; }
      Sleep(100);
      waited += 100;
    }
  }
  CloseServiceHandle(svc);
  CloseServiceHandle(sc);
  return stopped;
}

static int delete_service(void)
{
  SC_HANDLE sc, svc;
  int ok = 1;
  sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
  if (!sc) return 0;
  svc = OpenServiceW(sc, RG_SVC_NAME, DELETE);
  if (!svc) {
    DWORD e = GetLastError();
    CloseServiceHandle(sc);
    return e == ERROR_SERVICE_DOES_NOT_EXIST;
  }
  if (!DeleteService(svc)) ok = 0;
  CloseServiceHandle(svc);
  CloseServiceHandle(sc);
  return ok;
}

static void stop_agents(const wchar_t *exe)
{
  HANDLE snap;
  PROCESSENTRY32W pe;
  DWORD self = GetCurrentProcessId();
  int dbg = rg_u_priv(SE_DEBUG_NAME, 1);
  snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) {
    if (dbg == 0) rg_u_priv(SE_DEBUG_NAME, 0);
    return;
  }
  pe.dwSize = sizeof(pe);
  if (Process32FirstW(snap, &pe)) {
    do {
      HANDLE p;
      wchar_t path[MAX_PATH];
      DWORD n;
      if (pe.th32ProcessID == 0 || pe.th32ProcessID == self) continue;
      p = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ |
                      PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
      if (!p) continue;
      n = GetModuleFileNameExW(p, NULL, path, MAX_PATH);
      if (n > 0 && n < MAX_PATH && lstrcmpiW(path, exe) == 0) {
        TerminateProcess(p, 0);
        WaitForSingleObject(p, 5000);
      }
      CloseHandle(p);
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
  if (dbg == 0) rg_u_priv(SE_DEBUG_NAME, 0);
}

static int set_run_value(const wchar_t *exe)
{
  HKEY key;
  wchar_t data[MAX_PATH + 32];
  LONG r;
  DWORD cb;
  int n = lstrlenW(exe);
  if (n + 16 >= (int)(sizeof(data) / sizeof(data[0]))) return 0;
  data[0] = L'"';
  cpw(data + 1, exe);
  data[n + 1] = L'"';
  cpw(data + n + 2, L" --resident");
  r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, RG_SVC_RUN_KEY, 0, NULL, 0,
                      KEY_SET_VALUE, NULL, &key, NULL);
  if (r != ERROR_SUCCESS) return 0;
  cb = (DWORD)((lstrlenW(data) + 1) * sizeof(wchar_t));
  r = RegSetValueExW(key, RG_SVC_RUN_VALUE, 0, REG_SZ, (const BYTE *)data, cb);
  RegCloseKey(key);
  return r == ERROR_SUCCESS;
}

static int delete_run_value(void)
{
  HKEY key;
  LONG r;
  r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, RG_SVC_RUN_KEY, 0, KEY_SET_VALUE, &key);
  if (r != ERROR_SUCCESS) return r == ERROR_FILE_NOT_FOUND;
  r = RegDeleteValueW(key, RG_SVC_RUN_VALUE);
  RegCloseKey(key);
  return r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND;
}

static int config_service(SC_HANDLE svc, const wchar_t *cmd)
{
  SERVICE_FAILURE_ACTIONSW fa;
  SC_ACTION acts[3];
  if (!ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                            SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL,
                            NULL, NULL, NULL)) return 0;
  acts[0].Type = SC_ACTION_RESTART; acts[0].Delay = 5000;
  acts[1].Type = SC_ACTION_RESTART; acts[1].Delay = 5000;
  acts[2].Type = SC_ACTION_RESTART; acts[2].Delay = 5000;
  fa.dwResetPeriod = 86400;
  fa.lpRebootMsg = NULL;
  fa.lpCommand = NULL;
  fa.cActions = 3;
  fa.lpsaActions = acts;
  return ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa) ? 1 : 0;
}

static int service_exists(void)
{
  SC_HANDLE sc, svc;
  DWORD err;
  sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
  if (!sc) return -1;
  svc = OpenServiceW(sc, RG_SVC_NAME, SERVICE_QUERY_STATUS);
  if (svc) { CloseServiceHandle(svc); CloseServiceHandle(sc); return 1; }
  err = GetLastError();
  CloseServiceHandle(sc);
  return err == ERROR_SERVICE_DOES_NOT_EXIST ? 0 : -1;
}

static int install_service(const wchar_t *exe, int *created)
{
  SC_HANDLE sc, svc;
  wchar_t cmd[MAX_PATH + 32];
  int n = lstrlenW(exe);
  *created = 0;
  if (n + 16 >= (int)(sizeof(cmd) / sizeof(cmd[0]))) return 0;
  cmd[0] = L'"';
  cpw(cmd + 1, exe);
  cmd[n + 1] = L'"';
  cpw(cmd + n + 2, L" --service");
  sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
  if (!sc) return 0;
  svc = OpenServiceW(sc, RG_SVC_NAME,
                     SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START);
  if (svc) {
    if (!config_service(svc, cmd)) { CloseServiceHandle(svc); CloseServiceHandle(sc); return 0; }
  } else {
    if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) {
      CloseServiceHandle(sc);
      return 0;
    }
    svc = CreateServiceW(sc, RG_SVC_NAME, L"Ransome Guard", SERVICE_ALL_ACCESS,
                         SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                         SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    if (!svc) { CloseServiceHandle(sc); return 0; }
    *created = 1;
    if (!config_service(svc, cmd)) {
      CloseServiceHandle(svc);
      CloseServiceHandle(sc);
      return 0;
    }
  }
  CloseServiceHandle(svc);
  CloseServiceHandle(sc);
  return 1;
}

static int start_service(void)
{
  SC_HANDLE sc, svc;
  SERVICE_STATUS st;
  DWORD waited = 0;
  int ok = 0;
  sc = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
  if (!sc) return 0;
  svc = OpenServiceW(sc, RG_SVC_NAME, SERVICE_START | SERVICE_QUERY_STATUS);
  if (!svc) { CloseServiceHandle(sc); return 0; }
  if (!StartServiceW(svc, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
    CloseServiceHandle(svc);
    CloseServiceHandle(sc);
    return 0;
  }
  while (QueryServiceStatus(svc, &st)) {
    if (st.dwCurrentState == SERVICE_RUNNING) { ok = 1; break; }
    if (st.dwCurrentState == SERVICE_STOPPED) break;
    if (waited >= 10000) break;
    Sleep(100);
    waited += 100;
  }
  CloseServiceHandle(svc);
  CloseServiceHandle(sc);
  return ok;
}

static int write_default_ini(const wchar_t *path)
{
  static const char text[] = "[ransome]\r\n";
  HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
  DWORD n = 0;
  BOOL ok;
  if (f == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_EXISTS;
  ok = WriteFile(f, text, sizeof(text) - 1, &n, NULL);
  CloseHandle(f);
  return ok ? 1 : 0;
}

static int run_value_exists(void)
{
  HKEY key;
  LONG r;
  DWORD type = 0, cb = 0;
  r = RegOpenKeyExW(HKEY_LOCAL_MACHINE, RG_SVC_RUN_KEY, 0, KEY_QUERY_VALUE, &key);
  if (r == ERROR_FILE_NOT_FOUND) return 0;
  if (r != ERROR_SUCCESS) return -1;
  r = RegQueryValueExW(key, RG_SVC_RUN_VALUE, NULL, &type, NULL, &cb);
  RegCloseKey(key);
  if (r == ERROR_SUCCESS) return 1;
  if (r == ERROR_FILE_NOT_FOUND) return 0;
  return -1;
}

static int old_exe_path(wchar_t *out, const wchar_t *exe, DWORD pid)
{
  int n = lstrlenW(exe);
  if (n + 24 >= MAX_PATH) return 0;
  cpw(out, exe);
  wsprintfW(out + n, L".%lu.old", (unsigned long)pid);
  return 1;
}

static void rollback(int created_dir, int created_exe, int created_ini, int created_run,
                     int created_svc, int created_inc, int created_inc_parent,
                     int service_existed, const wchar_t *dir, const wchar_t *exe,
                     const wchar_t *ini, const wchar_t *incdir,
                     const wchar_t *incparent)
{
  if (created_svc) { stop_service(); delete_service(); }
  if (created_run) delete_run_value();
  if (created_ini) DeleteFileW(ini);
  if (created_exe) DeleteFileW(exe);
  if (created_inc) RemoveDirectoryW(incdir);
  if (created_inc_parent) RemoveDirectoryW(incparent);
  if (created_dir) RemoveDirectoryW(dir);
  if (service_existed) start_service();
}

static int do_install(const wchar_t *ini_arg, int quiet)
{
  wchar_t dir[MAX_PATH], exe[MAX_PATH], ini[MAX_PATH], tmp[MAX_PATH];
  wchar_t src[MAX_PATH];
  wchar_t incdir[MAX_PATH];
  wchar_t incparent[MAX_PATH];
  int created_dir = 0, created_exe = 0, created_ini = 0, created_run = 0, created_svc = 0;
  int created_inc = 0, created_inc_parent = 0, had_run = 0, service_existed = 0;
  int step = 0, have_old_exe, have_old_ini, have_old_dir;
  DWORD err = 0;
  DWORD pid = GetCurrentProcessId();
  if (!rg_u_install_dir(dir, MAX_PATH)) { step = RG_STEP_DIR; err = ERROR_PATH_NOT_FOUND; goto fail; }
  if (!rg_u_join(exe, MAX_PATH, dir, RG_SVC_EXE_NAME) ||
      !rg_u_join(ini, MAX_PATH, dir, RG_SVC_INI_NAME)) {
    step = RG_STEP_DIR; err = ERROR_BUFFER_OVERFLOW; goto fail;
  }
  have_old_exe = GetFileAttributesW(exe) != INVALID_FILE_ATTRIBUTES;
  have_old_ini = GetFileAttributesW(ini) != INVALID_FILE_ATTRIBUTES;
  have_old_dir = GetFileAttributesW(dir) != INVALID_FILE_ATTRIBUTES;
  if (!rg_u_ensure_install_dir()) { step = RG_STEP_DIR; err = GetLastError(); goto fail; }
  if (!have_old_dir) created_dir = 1;
  service_existed = service_exists() != 0;
  incdir[0] = incparent[0] = 0;
  if (rg_u_incidents_dir(incdir, MAX_PATH)) {
    wchar_t *p, *last = NULL;
    if (GetFileAttributesW(incdir) == INVALID_FILE_ATTRIBUTES) created_inc = 1;
    cpw(incparent, incdir);
    for (p = incparent; *p; p++) if (*p == L'\\') last = p;
    if (last) {
      *last = 0;
      if (GetFileAttributesW(incparent) == INVALID_FILE_ATTRIBUTES) created_inc_parent = 1;
    }
  }
  stop_service();
  stop_agents(exe);
  if (GetModuleFileNameW(NULL, src, MAX_PATH) == 0) { step = RG_STEP_COPY; err = GetLastError(); goto fail; }
  if (lstrcmpiW(src, exe) != 0) {
    int n = lstrlenW(dir);
    if (n + 40 >= MAX_PATH) { step = RG_STEP_COPY; err = ERROR_BUFFER_OVERFLOW; goto fail; }
    cpw(tmp, dir);
    cpw(tmp + n, L"\\rgagent.");
    {
      wchar_t num[16];
      int k = 0, v = (int)pid;
      char d[16];
      int nd = 0;
      while (v > 0 && nd < 10) { d[nd++] = (char)('0' + v % 10); v /= 10; }
      if (nd == 0) d[nd++] = '0';
      while (nd > 0) num[k++] = (wchar_t)d[--nd];
      num[k] = 0;
      cpw(tmp + n + 9, num);
    }
    cpw(tmp + lstrlenW(tmp), L".tmp");
    DeleteFileW(tmp);
    if (!CopyFileW(src, tmp, FALSE)) { step = RG_STEP_COPY; err = GetLastError(); goto fail; }
    SetFileAttributesW(tmp, FILE_ATTRIBUTE_NORMAL);
    if (have_old_exe) SetFileAttributesW(exe, FILE_ATTRIBUTE_NORMAL);
    if (!MoveFileExW(tmp, exe, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED |
                               MOVEFILE_WRITE_THROUGH)) {
      wchar_t old[MAX_PATH];
      if (!old_exe_path(old, exe, pid)) {
        step = RG_STEP_COPY; err = ERROR_BUFFER_OVERFLOW; DeleteFileW(tmp); goto fail;
      }
      DeleteFileW(old);
      if (!MoveFileExW(exe, old, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        step = RG_STEP_COPY; err = GetLastError(); DeleteFileW(tmp); goto fail;
      }
      if (!MoveFileExW(tmp, exe, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED |
                                 MOVEFILE_WRITE_THROUGH)) {
        MoveFileExW(old, exe, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        step = RG_STEP_COPY; err = GetLastError(); DeleteFileW(tmp); goto fail;
      }
      MoveFileExW(old, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    if (!have_old_exe) created_exe = 1;
  }
  {
    wchar_t zone[MAX_PATH + 24];
    cpw(zone, exe);
    cpw(zone + lstrlenW(zone), L":Zone.Identifier");
    DeleteFileW(zone);
  }
  if (ini_arg) {
    if (lstrcmpiW(ini_arg, ini) != 0) {
      if (have_old_ini) SetFileAttributesW(ini, FILE_ATTRIBUTE_NORMAL);
      if (!CopyFileW(ini_arg, ini, FALSE)) {
        step = RG_STEP_INI; err = GetLastError(); goto fail;
      }
      SetFileAttributesW(ini, FILE_ATTRIBUTE_NORMAL);
    }
    if (!have_old_ini) created_ini = 1;
  } else if (!have_old_ini) {
    wchar_t src_ini[MAX_PATH];
    wchar_t *slash = NULL;
    wchar_t *p;
    cpw(src_ini, src);
    for (p = src_ini; *p; p++) if (*p == L'\\') slash = p;
    if (slash) {
      *slash = 0;
      if (rg_u_join(src_ini, MAX_PATH, src_ini, RG_SVC_INI_NAME) &&
          GetFileAttributesW(src_ini) != INVALID_FILE_ATTRIBUTES) {
        if (!CopyFileW(src_ini, ini, FALSE)) {
          step = RG_STEP_INI; err = GetLastError(); goto fail;
        }
        SetFileAttributesW(ini, FILE_ATTRIBUTE_NORMAL);
      } else if (!write_default_ini(ini)) {
        step = RG_STEP_INI; err = GetLastError(); goto fail;
      }
    } else if (!write_default_ini(ini)) {
      step = RG_STEP_INI; err = GetLastError(); goto fail;
    }
    created_ini = 1;
  }
  if (!rg_u_ensure_incidents()) { step = RG_STEP_INCIDENTS; err = GetLastError(); goto fail; }
  had_run = run_value_exists();
  if (!set_run_value(exe)) { step = RG_STEP_RUN; err = GetLastError(); goto fail; }
  created_run = !had_run;
  if (!install_service(exe, &created_svc)) { step = RG_STEP_SERVICE; err = GetLastError(); goto fail; }
  if (!start_service()) { step = RG_STEP_START; err = GetLastError(); goto fail; }
  {
    char p[MAX_PATH * 3];
    char line[MAX_PATH * 3 + 32];
    const char *t = "RG INSTALL ok ";
    int n = 0;
    rg_u_w2u(dir, p, sizeof(p));
    while (*t) line[n++] = *t++;
    t = p;
    while (*t) line[n++] = *t++;
    line[n] = 0;
    rg_u_line(line);
  }
  msg_box(rg_str(RGS_INST_OK, 0), quiet);
  return 0;
fail:
  rollback(created_dir, created_exe, created_ini, created_run, created_svc, created_inc,
           created_inc_parent, service_existed, dir, exe, ini, incdir, incparent);
  {
    char line[96];
    wchar_t wmsg[160];
    wsprintfA(line, "RG ERROR install %d %u", step, (unsigned)err);
    rg_u_line(line);
    wsprintfW(wmsg, rg_str(RGS_INST_FAIL, 0), step, (int)err);
    msg_box(wmsg, quiet);
  }
  return 1;
}

static void sha_pin(const wchar_t *pin, unsigned char out[32])
{
  int need = WideCharToMultiByte(CP_UTF8, 0, pin, -1, NULL, 0, NULL, NULL);
  rg_sha256 s;
  rg_sha256_init(&s);
  if (need > 1) {
    char *u8 = (char *)VirtualAlloc(NULL, (SIZE_T)need, MEM_RESERVE | MEM_COMMIT,
                                    PAGE_READWRITE);
    if (u8) {
      if (WideCharToMultiByte(CP_UTF8, 0, pin, -1, u8, need, NULL, NULL) == need)
        rg_sha256_update(&s, (const uint8_t *)u8, (size_t)(need - 1));
      VirtualFree(u8, 0, MEM_RELEASE);
    }
  }
  rg_sha256_final(&s, out);
}

static int remove_exe(const wchar_t *exe)
{
  wchar_t old[MAX_PATH];
  DWORD pid;
  int n;
  SetFileAttributesW(exe, FILE_ATTRIBUTE_NORMAL);
  if (DeleteFileW(exe)) return 1;
  pid = GetCurrentProcessId();
  n = lstrlenW(exe);
  if (n + 32 >= MAX_PATH) return 0;
  if (!old_exe_path(old, exe, pid)) return 0;
  DeleteFileW(old);
  if (MoveFileExW(exe, old, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    MoveFileExW(old, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    return 1;
  }
  if (MoveFileExW(exe, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)) return 1;
  return 0;
}

static int clean_old_files(const wchar_t *dir)
{
  WIN32_FIND_DATAW fd;
  HANDLE f;
  wchar_t pat[MAX_PATH];
  int left = 0;
  if (!rg_u_join(pat, MAX_PATH, dir, L"rgagent.exe.*.old")) return 0;
  f = FindFirstFileW(pat, &fd);
  if (f == INVALID_HANDLE_VALUE) return 0;
  do {
    wchar_t p[MAX_PATH];
    if (!rg_u_join(p, MAX_PATH, dir, fd.cFileName)) continue;
    if (!DeleteFileW(p)) {
      MoveFileExW(p, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
      left = 1;
    }
  } while (FindNextFileW(f, &fd));
  FindClose(f);
  return left;
}

/* 고정 디스크 맨 위와 사용자마다의 내 문서에 남은 미끼를 지운다. 내용이 우리 것과 한 바이트라도 다르면 두고 간다. */
static void remove_decoys_in(const wchar_t *dir)
{
  static const wchar_t *const pat[2] = { L"!000_예산*.xlsx", L"힣_보관*.docx" };
  WIN32_FIND_DATAW fd;
  wchar_t p[MAX_PATH];
  int i;
  for (i = 0; i < 2; i++) {
    HANDLE f;
    if (!rg_u_join(p, MAX_PATH, dir, pat[i])) continue;
    f = FindFirstFileW(p, &fd);
    if (f == INVALID_HANDLE_VALUE) continue;
    do {
      if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
      if (rg_u_join(p, MAX_PATH, dir, fd.cFileName) && rg_u_is_decoy(p)) DeleteFileW(p);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
  }
}

static void remove_decoys(void)
{
  static const wchar_t *const docs[3] = { L"Documents", L"My Documents", L"내 문서" };
  wchar_t root[4] = L"C:\\", users[MAX_PATH], pat[MAX_PATH], one[MAX_PATH], dir[MAX_PATH];
  WIN32_FIND_DATAW fd;
  wchar_t *p, *last = NULL;
  HANDLE f;
  int i;
  for (root[0] = L'C'; root[0] <= L'Z'; root[0]++)
    if (GetDriveTypeW(root) == DRIVE_FIXED) remove_decoys_in(root);
  /* 내 사용자 폴더의 한 칸 위가 모든 사용자 폴더가 있는 곳이다 */
  if (SHGetFolderPathW(NULL, CSIDL_PROFILE, NULL, SHGFP_TYPE_CURRENT, users) != S_OK) return;
  for (p = users; *p; p++) if (*p == L'\\') last = p;
  if (!last) return;
  *last = 0;
  if (!rg_u_join(pat, MAX_PATH, users, L"*")) return;
  f = FindFirstFileW(pat, &fd);
  if (f == INVALID_HANDLE_VALUE) return;
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || fd.cFileName[0] == L'.' ||
        (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
    if (!rg_u_join(one, MAX_PATH, users, fd.cFileName)) continue;
    for (i = 0; i < 3; i++) {
      DWORD a;
      if (!rg_u_join(dir, MAX_PATH, one, docs[i])) continue;
      a = GetFileAttributesW(dir);
      if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
      remove_decoys_in(dir);
    }
  } while (FindNextFileW(f, &fd));
  FindClose(f);
}

static int do_uninstall(const wchar_t *pin, int have_pin, int quiet)
{
  wchar_t dir[MAX_PATH], exe[MAX_PATH], ini[MAX_PATH];
  unsigned char want[32];
  int need_pin = 0;
  dir[0] = exe[0] = ini[0] = 0;
  if (rg_u_install_dir(dir, MAX_PATH) &&
      rg_u_join(exe, MAX_PATH, dir, RG_SVC_EXE_NAME) &&
      rg_u_join(ini, MAX_PATH, dir, RG_SVC_INI_NAME)) {
    need_pin = rg_u_read_pin_hash(ini, want);
  } else {
    exe[0] = 0;
  }
  if (need_pin) {
    unsigned char got[32];
    int diff = 0, i, ok = 0;
    if (have_pin && pin) {
      sha_pin(pin, got);
      for (i = 0; i < 32; i++) diff |= (int)(got[i] ^ want[i]);
      ok = diff == 0;
    }
    if (!ok) {
      rg_u_line("RG ERROR pin");
      msg_box(rg_str(RGS_UNINST_PIN, 0), quiet);
      return 5;
    }
  }
  stop_service();
  delete_service();
  delete_run_value();
  if (exe[0]) {
    stop_agents(exe);
    remove_decoys();
    remove_exe(exe);
    SetFileAttributesW(ini, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(ini);
  }
  if (dir[0]) {
    WIN32_FIND_DATAW fd;
    HANDLE f;
    wchar_t pat[MAX_PATH];
    if (rg_u_join(pat, MAX_PATH, dir, L"rgagent.*.tmp")) {
      f = FindFirstFileW(pat, &fd);
      if (f != INVALID_HANDLE_VALUE) {
        do {
          wchar_t p[MAX_PATH];
          if (rg_u_join(p, MAX_PATH, dir, fd.cFileName)) DeleteFileW(p);
        } while (FindNextFileW(f, &fd));
        FindClose(f);
      }
    }
    if (clean_old_files(dir)) MoveFileExW(dir, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    RemoveDirectoryW(dir);
  }
  {
    int step = 0;
    DWORD err = 0;
    if (service_exists() != 0) { step = 1; err = ERROR_SERVICE_EXISTS; }
    else if (run_value_exists() != 0) { step = 2; err = ERROR_FILE_EXISTS; }
    else if (exe[0] && GetFileAttributesW(exe) != INVALID_FILE_ATTRIBUTES) {
      step = 3; err = ERROR_ACCESS_DENIED;
    }
    if (step) {
      char line[96];
      wchar_t wmsg[160];
      wsprintfA(line, "RG ERROR uninstall %d %u", step, (unsigned)err);
      rg_u_line(line);
      wsprintfW(wmsg, rg_str(RGS_INST_FAIL, 0), step, (int)err);
      msg_box(wmsg, quiet);
      return 1;
    }
  }
  rg_u_line("RG UNINSTALL ok");
  msg_box(rg_str(RGS_UNINST_OK, 0), quiet);
  return 0;
}

static void quote_arg(wchar_t *out, int cap, const wchar_t *arg)
{
  int i = 0, n = 0;
  int need_quote = (arg[0] == 0);
  const wchar_t *p;
  for (p = arg; *p; p++) if (*p == L' ' || *p == L'\t' || *p == L'"') need_quote = 1;
  if (!need_quote) {
    while (arg[n] && n + 1 < cap) { out[n] = arg[n]; n++; }
    out[n] = 0;
    return;
  }
  if (n + 1 < cap) out[n++] = L'"';
  while (arg[i]) {
    if (arg[i] == L'"') {
      if (n + 2 < cap) out[n++] = L'\\';
      if (n + 1 < cap) out[n++] = L'"';
    } else if (n + 1 < cap) out[n++] = arg[i];
    i++;
  }
  if (n + 1 < cap) out[n++] = L'"';
  out[n] = 0;
}

static int elevate(int argc, wchar_t **argv, int quiet)
{
  SHELLEXECUTEINFOW se;
  wchar_t params[2048];
  wchar_t one[1024];
  DWORD code = 1;
  int i, n = 0;
  params[0] = 0;
  for (i = 1; i < argc; i++) {
    int k;
    quote_arg(one, 1024, argv[i]);
    if (i > 1 && n + 1 < 2048) params[n++] = L' ';
    for (k = 0; one[k] && n + 1 < 2048; k++) params[n++] = one[k];
    params[n] = 0;
  }
  rg_u_zero(&se, sizeof(se));
  se.cbSize = sizeof(se);
  se.fMask = SEE_MASK_NOCLOSEPROCESS;
  se.lpVerb = L"runas";
  se.lpFile = g_self;
  se.lpParameters = params;
  se.nShow = SW_SHOWNORMAL;
  if (!ShellExecuteExW(&se)) {
    msg_box(rg_str(RGS_INST_ADMIN, 0), quiet);
    return 1;
  }
  if (se.hProcess) {
    WaitForSingleObject(se.hProcess, INFINITE);
    if (!GetExitCodeProcess(se.hProcess, &code)) code = 1;
    CloseHandle(se.hProcess);
  }
  return (int)code;
}

static int need_admin(int quiet)
{
  if (rg_u_is_admin()) return 0;
  if (!rg_u_vista_plus()) {
    msg_box(rg_str(RGS_INST_ADMIN, 0), quiet);
    return 1;
  }
  return -1;
}

int rg_svc_cli(int argc, wchar_t **argv, int *exit_code)
{
  int i, mode = 0, quiet = 0, have_pin = 0, adm;
  const wchar_t *ini = NULL, *pin = NULL;
  for (i = 1; i < argc; i++) {
    if (!lstrcmpW(argv[i], L"--quiet")) quiet = 1;
    else if (!lstrcmpW(argv[i], L"--install")) {
      if (mode && mode != 1) { *exit_code = 2; return 1; }
      mode = 1;
    } else if (!lstrcmpW(argv[i], L"--uninstall")) {
      if (mode && mode != 2) { *exit_code = 2; return 1; }
      mode = 2;
    } else if (!lstrcmpW(argv[i], L"--service")) {
      if (mode && mode != 3) { *exit_code = 2; return 1; }
      mode = 3;
    } else if (!lstrcmpW(argv[i], L"--ini") && i + 1 < argc) ini = argv[++i];
    else if (!lstrcmpW(argv[i], L"--pin") && i + 1 < argc) { pin = argv[++i]; have_pin = 1; }
  }
  if (!mode) return 0;
  GetModuleFileNameW(NULL, g_self, MAX_PATH);
  if (mode == 3) { *exit_code = run_service(); return 1; }
  adm = need_admin(quiet);
  if (adm < 0) { *exit_code = elevate(argc, argv, quiet); return 1; }
  if (adm > 0) { *exit_code = 1; return 1; }
  if (mode == 1) *exit_code = do_install(ini, quiet);
  else *exit_code = do_uninstall(pin, have_pin, quiet);
  return 1;
}