#include "rg_sense_rules.h"
#include <stdio.h>

static int fails;
static uint16_t ubuf[8192];

#define CHECK(x) do { if (!(x)) { printf("FAIL %d: %s\n", __LINE__, #x); fails++; } } while (0)

static const uint16_t *U(const char *s) {
  int i = 0;
  while (s[i] && i < 8191) { ubuf[i] = (uint16_t)(unsigned char)s[i]; i++; }
  ubuf[i] = 0;
  return ubuf;
}

static void set16(uint16_t *d, const char *s) {
  int i = 0;
  while (s[i]) { d[i] = (uint16_t)(unsigned char)s[i]; i++; }
  d[i] = 0;
}

static void test_cmd(void) {
  CHECK(rg_cmd_inhibit(U("vssadmin delete shadows")) == 1);
  CHECK(rg_cmd_inhibit(U("VSSADMIN.EXE DELETE SHADOWS /ALL /QUIET")) == 1);
  CHECK(rg_cmd_inhibit(U("C:\\Windows\\System32\\vssadmin.exe delete shadows")) == 1);
  CHECK(rg_cmd_inhibit(U("\"C:\\Program Files\\VSS\\vssadmin.exe\" delete shadows")) == 1);
  CHECK(rg_cmd_inhibit(U("v^ssadmin delete shadows")) == 1);
  CHECK(rg_cmd_inhibit(U("vssadmin\tdelete\tshadows")) == 1);
  CHECK(rg_cmd_inhibit(U("cmd /c \"vssadmin delete shadows\"")) == 1);
  CHECK(rg_cmd_inhibit(U("cmd /c vssadmin delete shadows")) == 1);
  CHECK(rg_cmd_inhibit(U("C:\\Windows\\System32\\cmd.exe /d /c \"\"C:\\Program Files\\VSS\\vssadmin.exe\" delete shadows /all\"")) == 1);
  CHECK(rg_cmd_inhibit(U("cmd /c \"v^ssadmin delete shadows\"")) == 1);
  CHECK(rg_cmd_inhibit(U("cmd /c\"vssadmin delete shadows\"")) == 1);
  CHECK(rg_cmd_inhibit(U("cmd /c\"C:\\Windows\\System32\\vssadmin.exe delete shadows\"")) == 1);
  CHECK(rg_cmd_inhibit(U("\"vssadmin delete shadows\"")) == 1);
  CHECK(rg_cmd_inhibit(U("vssadmin list shadows")) == 0);
  CHECK(rg_cmd_inhibit(U("vssadmin resize shadowstorage /for=C: /on=C: /maxsize=10%")) == 2);
  CHECK(rg_cmd_inhibit(U("vssadmin")) == 0);

  CHECK(rg_cmd_inhibit(U("wmic shadowcopy delete")) == 3);
  CHECK(rg_cmd_inhibit(U("wmic shadowcopy where \"ID={x}\" call delete")) == 3);
  CHECK(rg_cmd_inhibit(U("wmic /namespace:\\\\root\\cimv2 path Win32_ShadowCopy call delete")) == 3);
  CHECK(rg_cmd_inhibit(U("wmic os get")) == 0);

  CHECK(rg_cmd_inhibit(U("wbadmin delete catalog")) == 4);
  CHECK(rg_cmd_inhibit(U("wbadmin delete systemstatebackup")) == 4);
  CHECK(rg_cmd_inhibit(U("wbadmin delete backup -keepVersions:0")) == 4);
  CHECK(rg_cmd_inhibit(U("wbadmin get versions")) == 0);
  CHECK(rg_cmd_inhibit(U("wbadmin delete foo")) == 0);

  CHECK(rg_cmd_inhibit(U("bcdedit /set {default} recoveryenabled no")) == 5);
  CHECK(rg_cmd_inhibit(U("bcdedit /set {current} bootstatuspolicy ignoreallfailures")) == 6);
  CHECK(rg_cmd_inhibit(U("bcdedit /enum")) == 0);

  CHECK(rg_cmd_inhibit(U("powershell -Command \"Get-WmiObject win32_shadowcopy | Remove-WmiObject\"")) == 7);
  CHECK(rg_cmd_inhibit(U("powershell -Command \"Get-WmiObject -Class Win32_ShadowCopy | ForEach-Object { $_.Delete() }\"")) == 7);
  CHECK(rg_cmd_inhibit(U("pwsh -c \"Get-CimInstance -ClassName Win32_ShadowCopy | Remove-CimInstance\"")) == 7);
  CHECK(rg_cmd_inhibit(U("powershell -Command \"Get-WmiObject Win32_ShadowCopy | Select-Object Name\"")) == 0);

  CHECK(rg_cmd_inhibit(U("diskshadow \"delete shadows\"")) == 8);
  CHECK(rg_cmd_inhibit(U("diskshadow /s script.dsh")) == 0);

  CHECK(rg_cmd_inhibit(U("wevtutil cl System")) == 9);
  CHECK(rg_cmd_inhibit(U("wevtutil clear-log Security")) == 9);
  CHECK(rg_cmd_inhibit(U("wevtutil qe System")) == 0);

  CHECK(rg_cmd_inhibit(U("fsutil usn deletejournal /d C:")) == 10);
  CHECK(rg_cmd_inhibit(U("fsutil usn queryjournal C:")) == 0);

  CHECK(rg_cmd_inhibit(U("cipher /w:C:\\")) == 11);
  CHECK(rg_cmd_inhibit(U("cipher C: /w")) == 11);
  CHECK(rg_cmd_inhibit(U("cipher /e C:\\")) == 0);

  CHECK(rg_cmd_inhibit(U("net stop vss")) == 12);
  CHECK(rg_cmd_inhibit(U("net stop \"SQL Server (MSSQLSERVER)\"")) == 12);
  CHECK(rg_cmd_inhibit(U("sc stop VeeamBackupSvc")) == 12);
  CHECK(rg_cmd_inhibit(U("sc config vss start= disabled")) == 12);
  CHECK(rg_cmd_inhibit(U("sc config vss start= auto")) == 0);
  CHECK(rg_cmd_inhibit(U("taskkill /f /im sqlservr.exe")) == 12);
  CHECK(rg_cmd_inhibit(U("taskkill /im Veeam.Backup.Service.exe")) == 12);
  CHECK(rg_cmd_inhibit(U("net start vss")) == 0);
  CHECK(rg_cmd_inhibit(U("net stop spooler")) == 0);
  CHECK(rg_cmd_inhibit(U("sc query vss")) == 0);
  CHECK(rg_cmd_inhibit(U("taskkill /im notepad.exe")) == 0);

  CHECK(rg_cmd_inhibit(U("reagentc /disable")) == 13);
  CHECK(rg_cmd_inhibit(U("reagentc /info")) == 0);

  CHECK(rg_cmd_inhibit(U("schtasks /delete /tn \"\\Microsoft\\Windows\\SystemRestore\\SR\" /f")) == 14);
  CHECK(rg_cmd_inhibit(U("schtasks /change /tn \"\\Microsoft\\Windows\\SystemRestore\\SR\" /disable")) == 14);
  CHECK(rg_cmd_inhibit(U("schtasks /query /tn \"\\Microsoft\\Windows\\SystemRestore\\SR\"")) == 0);

  CHECK(rg_cmd_inhibit(U("manage-bde -on C: -RecoveryPassword -SkipHardwareTest")) == 15);
  CHECK(rg_cmd_inhibit(U("C:\\Windows\\System32\\manage-bde.exe -protectors -delete C:")) == 15);
  CHECK(rg_cmd_inhibit(U("manage-bde -lock D: -ForceDismount")) == 15);
  CHECK(rg_cmd_inhibit(U("MANAGE-BDE.EXE /ChangePassword C:")) == 15);
  CHECK(rg_cmd_inhibit(U("manage-bde -forcerecovery C:")) == 15);
  CHECK(rg_cmd_inhibit(U("cmd /c \"manage-bde -protectors -delete C: -type TPM\"")) == 15);
  CHECK(rg_cmd_inhibit(U("cscript C:\\Windows\\System32\\manage-bde.wsf -on C:")) == 15);
  CHECK(rg_cmd_inhibit(U("powershell -Command \"Enable-BitLocker -MountPoint C: -PasswordProtector\"")) == 15);
  CHECK(rg_cmd_inhibit(U("powershell Remove-BitLockerKeyProtector -MountPoint C:")) == 15);
  CHECK(rg_cmd_inhibit(U("powershell \"(gwmi -ns root/cimv2/security/microsoftvolumeencryption Win32_EncryptableVolume).ProtectKeyWithPassphrase(1)\"")) == 15);
  CHECK(rg_cmd_inhibit(U("bcdedit /set {default} safeboot network")) == 15);
  CHECK(rg_cmd_inhibit(U("bcdedit /deletevalue {default} safeboot")) == 0);
  CHECK(rg_cmd_inhibit(U("bcdedit -deletevalue {default} safeboot")) == 0);
  CHECK(rg_cmd_inhibit(U("powershell -Command \"manage-bde -on C:\"")) == 15);
  CHECK(rg_cmd_inhibit(U("powershell.exe -NoProfile -Command \"vssadmin delete shadows /all /quiet\"")) == 1);
  CHECK(rg_cmd_inhibit(U("powershell vssadmin delete shadows /all")) == 1);
  CHECK(rg_cmd_inhibit(U("powershell -c \"cmd /c vssadmin delete shadows\"")) == 1);
  CHECK(rg_cmd_inhibit(U("powershell -Command \"manage-bde -status\"")) == 0);
  CHECK(rg_cmd_inhibit(U("powershell -File \"vssadmin delete shadows.ps1\"")) == 0);
  CHECK(rg_cmd_inhibit(U("powershell -Command Get-Process python")) == 0);
  /* 그림자 복사본 삭제와 디스크 잠금이 한 줄에 있으면 잠금으로 친다: 끄면 다시 열지 못할 수 있다 */
  CHECK(rg_cmd_inhibit(U("powershell \"gwmi Win32_ShadowCopy | Remove-WmiObject; Enable-BitLocker C:\"")) == 15);
  CHECK(rg_cmd_inhibit(U("manage-bde -status")) == 0);
  CHECK(rg_cmd_inhibit(U("manage-bde -off C:")) == 0);
  CHECK(rg_cmd_inhibit(U("manage-bde -unlock D: -RecoveryPassword 1")) == 0);
  CHECK(rg_cmd_inhibit(U("manage-bde -protectors -disable C: -RebootCount 1")) == 0);
  CHECK(rg_cmd_inhibit(U("manage-bde -protectors -add C: -RecoveryPassword")) == 0);
  CHECK(rg_cmd_inhibit(U("manage-bde -protectors -get C:")) == 0);
  CHECK(rg_cmd_inhibit(U("powershell Get-BitLockerVolume")) == 0);
  CHECK(rg_cmd_inhibit(U("powershell Suspend-BitLocker -MountPoint C:")) == 0);
  CHECK(rg_cmd_inhibit(U("powershell gwmi Win32_EncryptableVolume")) == 0);
  CHECK(rg_cmd_inhibit(U("notepad manage-bde -on.txt")) == 0);

  CHECK(rg_cmd_inhibit(U("notepad.exe \"vssadmin delete shadows.txt\"")) == 0);
  CHECK(rg_cmd_inhibit(U("C:\\Windows\\notepad.exe \"C:\\Users\\kim\\vssadmin delete shadows.txt\"")) == 0);
  CHECK(rg_cmd_inhibit(U("cmd /c notepad.exe \"vssadmin delete shadows.txt\"")) == 0);
  CHECK(rg_cmd_inhibit(U("cmd /c \"wbadmin get versions\"")) == 0);
  CHECK(rg_cmd_inhibit(U("cmd /c \"bcdedit /enum\"")) == 0);
  CHECK(rg_cmd_inhibit(U("cmd /c \"cipher /e\"")) == 0);
  CHECK(rg_cmd_inhibit(U("cmd /c \"fsutil usn queryjournal C:\"")) == 0);
  CHECK(rg_cmd_inhibit(U("cmd /c \"wmic os get\"")) == 0);
  CHECK(rg_cmd_inhibit(U("cmd /c \"C:\\Program Files\\VSS\\vssadmin.exe\" delete shadows")) == 1);
  CHECK(rg_cmd_inhibit(U("cmd /c \"net stop vss\"")) == 12);
  CHECK(rg_cmd_inhibit(U("cmd /c \"vssadmin delete shadows\" /all")) == 1);
  CHECK(rg_cmd_inhibit(U("cmd /c \"net stop vss\" /y")) == 12);
  CHECK(rg_cmd_inhibit(U("cmd /c \"wevtutil cl System\"")) == 9);
  CHECK(rg_cmd_inhibit(U("cmd /c \"cipher /w:C:\\\"\"")) == 11);
  CHECK(rg_cmd_inhibit(U("cmd /c \"reagentc /disable\"")) == 13);
  CHECK(rg_cmd_inhibit(U("cmd /c \"diskshadow \"\"delete shadows\"\"")) == 8);
  CHECK(rg_cmd_inhibit(U("cmd /c \"fsutil usn deletejournal /d C:\"")) == 10);
  CHECK(rg_cmd_inhibit(U("cmd /c \"wbadmin delete catalog\"")) == 4);
  CHECK(rg_cmd_inhibit(U("cmd /c \"bcdedit /set {default} recoveryenabled no\"")) == 5);
  CHECK(rg_cmd_inhibit(U("cmd /c \"wmic shadowcopy delete\"")) == 3);
  CHECK(rg_cmd_inhibit(U("cmd /c \"powershell -Command \\\"Get-WmiObject Win32_ShadowCopy | Remove-WmiObject\\\"\"")) == 7);
  CHECK(rg_cmd_inhibit(U("cmd /c \"schtasks /delete /tn \\\"\\Microsoft\\Windows\\SystemRestore\\SR\\\" /f\"")) == 14);
  CHECK(rg_cmd_inhibit(U("cmd /c")) == 0);
  CHECK(rg_cmd_inhibit(U("")) == 0);
  CHECK(rg_cmd_inhibit(NULL) == 0);
}

static void test_proc_kind(void) {
  static uint16_t w[260], s[260], pf[260], pf86[260], user[260], tmp[260];
  rg_sense_dirs d;
  uint16_t k;

  set16(w, "C:\\Windows");
  set16(s, "C:\\Windows\\System32");
  set16(pf, "C:\\Program Files");
  set16(pf86, "C:\\Program Files (x86)");
  set16(user, "C:\\Users");
  set16(tmp, "C:\\Users\\kim\\AppData\\Local\\Temp");
  d.windows = w; d.system = s; d.program_files = pf; d.program_files_x86 = pf86;
  d.user_profile = user; d.temp = tmp;
  d.removable_drives = (uint32_t)1u << 3;  /* D: */
  d.network_drives = (uint32_t)1u << 25;   /* Z: */

  k = rg_proc_kind(U("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"), &d);
  CHECK(k == (uint16_t)(RG_LOC_SYSTEM | RG_PROC_SCRIPT_HOST));
  k = rg_proc_kind(U("C:\\Program Files\\nodejs\\node.exe"), &d);
  CHECK(k == (uint16_t)(RG_LOC_PROGRAM_FILES | RG_PROC_SCRIPT_HOST));
  k = rg_proc_kind(U("C:\\Program Files (x86)\\app\\wscript.exe"), &d);
  CHECK(k == (uint16_t)(RG_LOC_PROGRAM_FILES | RG_PROC_SCRIPT_HOST));
  k = rg_proc_kind(U("C:\\Users\\kim\\AppData\\Local\\Temp\\evil.exe"), &d);
  CHECK(k == RG_LOC_TEMP);
  k = rg_proc_kind(U("c:\\users\\KIM\\appdata\\local\\temp\\evil.exe"), &d);
  CHECK(k == RG_LOC_TEMP);
  k = rg_proc_kind(U("C:\\Users\\kim\\Documents\\a.exe"), &d);
  CHECK(k == RG_LOC_USER);
  k = rg_proc_kind(U("D:\\data\\a.exe"), &d);
  CHECK(k == RG_LOC_REMOVABLE);
  k = rg_proc_kind(U("Z:\\share\\a.exe"), &d);
  CHECK(k == RG_LOC_NETWORK);
  k = rg_proc_kind(U("\\\\server\\share\\a.exe"), &d);
  CHECK(k == RG_LOC_NETWORK);
  k = rg_proc_kind(U("\\\\?\\C:\\Windows\\System32\\a.exe"), &d);
  CHECK(k == RG_LOC_SYSTEM);
  k = rg_proc_kind(U("C:\\tools\\ollama.exe"), &d);
  CHECK(k == RG_PROC_LLM_RUNTIME);
  k = rg_proc_kind(U("C:\\tools\\LM Studio.exe"), &d);
  CHECK(k == RG_PROC_LLM_RUNTIME);
  k = rg_proc_kind(U("C:\\tools\\text-generation-webui.exe"), &d);
  CHECK(k == RG_PROC_LLM_RUNTIME);
  k = rg_proc_kind(U("C:\\tools\\llama-server.exe"), &d);
  CHECK(k == RG_PROC_LLM_RUNTIME);
  k = rg_proc_kind(U("C:\\tools\\jan.exe"), &d);
  CHECK(k == RG_PROC_LLM_RUNTIME);
  k = rg_proc_kind(U("C:\\tools\\janet.exe"), &d);
  CHECK(k == 0);
  k = rg_proc_kind(U("C:\\tools\\python.exe"), &d);
  CHECK(k == RG_PROC_SCRIPT_HOST);
  k = rg_proc_kind(U("C:\\Windows\\System32\\a.exe"), NULL);
  CHECK(k == 0);
  k = rg_proc_kind(U("powershell.exe"), NULL);
  CHECK(k == RG_PROC_SCRIPT_HOST);
  k = rg_proc_kind(U("ollama.exe"), NULL);
  CHECK(k == RG_PROC_LLM_RUNTIME);
  k = rg_proc_kind(U("C:\\Users\\kim\\AppData\\Local\\Temp\\powershell.exe"), &d);
  CHECK(k == (uint16_t)(RG_LOC_TEMP | RG_PROC_SCRIPT_HOST));
  k = rg_proc_kind(NULL, &d);
  CHECK(k == 0);

  {
    rg_sense_dirs z;
    static uint16_t only[260];
    z.windows = NULL; z.system = NULL; z.program_files = NULL; z.program_files_x86 = NULL;
    z.user_profile = NULL; z.temp = NULL; z.removable_drives = 0; z.network_drives = 0;
    set16(only, "C:\\Windows\\System32");
    z.system = only;
    CHECK(rg_proc_kind(U("C:\\Windows\\System32\\x.exe"), &z) == RG_LOC_SYSTEM);
    set16(only, "C:\\Program Files (x86)");
    z.system = NULL; z.program_files_x86 = only;
    CHECK(rg_proc_kind(U("C:\\Program Files (x86)\\x\\y.exe"), &z) == RG_LOC_PROGRAM_FILES);
    set16(only, "C:\\Users\\kim");
    z.program_files_x86 = NULL; z.user_profile = only;
    CHECK(rg_proc_kind(U("C:\\Users\\kim\\Docs\\y.exe"), &z) == RG_LOC_USER);
    set16(only, "C:\\Users\\kim\\AppData\\Local\\Temp\\");
    z.user_profile = NULL; z.temp = only;
    CHECK(rg_proc_kind(U("C:\\Users\\kim\\AppData\\Local\\Temp\\y.exe"), &z) == RG_LOC_TEMP);
  }
}

static void test_ports(void) {
  CHECK(rg_llm_port(11434) == 1);
  CHECK(rg_llm_port(1234) == 1);
  CHECK(rg_llm_port(8080) == 1);
  CHECK(rg_llm_port(5001) == 1);
  CHECK(rg_llm_port(4891) == 1);
  CHECK(rg_llm_port(1337) == 1);
  CHECK(rg_llm_port(80) == 0);
  CHECK(rg_llm_port(443) == 0);
  CHECK(rg_llm_port(11435) == 0);
  CHECK(rg_llm_port(0) == 0);
}

static void test_rank(void) {
  rg_rank_item it[6];
  rg_rank_out out[3];
  int i, n;

  for (i = 0; i < 6; i++) {
    int j;
    it[i].pid = (uint32_t)(100 + i);
    it[i].age_s = 10;
    it[i].loc = 3;
    it[i].image[0] = (uint16_t)('a' + i);
    it[i].image[1] = 0;
    it[i].n_samples = 1;
    for (j = 0; j < RG_RANK_HIST; j++) it[i].wr_bytes[j] = 0;
  }
  it[0].pid = 100; /* self */
  it[1].pid = 4;   /* system */
  it[2].loc = RG_LOC_SYSTEM;
  it[2].wr_bytes[0] = 900u * 1024u;
  it[3].wr_bytes[0] = 100u * 1024u;
  it[4].wr_bytes[0] = 300u * 1024u;
  it[5].wr_bytes[0] = 50u * 1024u;

  n = rg_rank(it, 6, 100, out, 3);
  CHECK(n == 3);
  CHECK(out[0].pid == 104);
  CHECK(out[0].wr_kbps == 300);
  CHECK(out[1].pid == 103);
  CHECK(out[1].wr_kbps == 100);
  CHECK(out[2].pid == 105);
  CHECK(out[2].wr_kbps == 50);

  n = rg_rank(it, 6, 100, out, 1);
  CHECK(n == 1);
  CHECK(out[0].pid == 104);
}

int main(void) {
  test_cmd();
  test_proc_kind();
  test_ports();
  test_rank();
  if (fails) { printf("%d checks failed\n", fails); return 1; }
  printf("sense rules ok\n");
  return 0;
}