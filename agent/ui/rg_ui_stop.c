#include "rg_ui_int.h"
#include <powrprof.h>

static void shutdown_privilege(void) {
  TOKEN_PRIVILEGES tp;
  HANDLE t;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t)) return;
  tp.PrivilegeCount = 1;
  tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
  if (LookupPrivilegeValueW(NULL, L"SeShutdownPrivilege", &tp.Privileges[0].Luid)) AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL);
  CloseHandle(t);
}

int rg_ui_stop_cuts(const rg_cfg *c) { return c->stop_action != 0 || !IsPwrHibernateAllowed(); }

int rg_ui_stop(rg_host *h, int may_cut) {
  const rg_cfg *c = rg_host_cfg(h);
  int hibernate = !rg_ui_stop_cuts(c);
  if (!hibernate && !may_cut) { rg_host_log(h, "RG STOP none"); return 0; }
  if (c->dry_stop) {
    rg_host_log(h, hibernate ? "RG STOP dry hibernate" : "RG STOP dry poweroff");
    return 0;
  }
  shutdown_privilege();
  if (hibernate) {
    rg_host_log(h, "RG STOP hibernate");
    if (SetSuspendState(TRUE, TRUE, FALSE)) return 1;
    if (!may_cut) { rg_host_log(h, "RG STOP failed"); return 0; } /* 자동 멈춤은 전원 끄기로 넘어가지 않는다 */
  }
  rg_host_log(h, "RG STOP poweroff");
  if (!ExitWindowsEx(EWX_POWEROFF | EWX_FORCE, 0)) rg_host_log(h, "RG STOP failed");
  return 0;
}
