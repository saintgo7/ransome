/* 프로세스·명령·연결 감지. 관찰만 하고 다른 프로세스를 바꾸지 않는다. */
#include <winsock2.h>
#include <windows.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <psapi.h>
#include "rg_host.h"
#include "rg_event.h"
#include "rg_sense_rules.h"

#define SENSE_MAX_PROCS 512
#define SENSE_MAX_HANDLES 200
#define SENSE_IMAGE_CAP 260
#define SENSE_CMD_CAP 512
#define SENSE_TCP_STATIC 65536
#define SENSE_LLM_PORTS 8
#define SENSE_LLM_SEEN 64

typedef LONG (WINAPI *rg_qip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *rg_qip64_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG (WINAPI *rg_read64_t)(HANDLE, ULONGLONG, void *, ULONGLONG, ULONGLONG *);

typedef struct {
  LONG exit_status;
  ULONG peb;
  ULONG affinity;
  LONG priority;
  ULONG pid;
  ULONG ppid;
} rg_pbi32;

typedef struct {
  LONG exit_status;
  ULONG pad0;
  ULONGLONG peb;
  ULONGLONG affinity;
  LONG priority;
  ULONG pad1;
  ULONGLONG pid;
  ULONGLONG ppid;
} rg_pbi64;

typedef struct {
  uint32_t pid;
  uint32_t create_lo, create_hi;
  uint32_t first_seen;
  uint16_t image[SENSE_IMAGE_CAP];
  uint16_t cmd[SENSE_CMD_CAP];
  uint16_t kind;
  uint8_t cmd_state; /* 0 아직, 1 읽음, 2 포기 */
  uint8_t cmd_tries;
  uint8_t baseline;
  uint8_t seen;
  uint8_t io_denied;
  uint8_t io_have_prev;
  uint8_t io_hist_n;
  uint8_t io_hist_pos;
  uint8_t n_llm;
  uint16_t llm_ports[SENSE_LLM_PORTS];
  HANDLE io;
  uint64_t io_prev;
  uint64_t io_hist[RG_RANK_HIST];
} sense_proc;

typedef struct {
  uint32_t pid;
  uint32_t port;
} sense_llm_seen;

typedef struct {
  rg_sense_dirs dirs;
  uint16_t dir_windows[MAX_PATH];
  uint16_t dir_system[MAX_PATH];
  uint16_t dir_pf[MAX_PATH];
  uint16_t dir_pf86[MAX_PATH];
  uint16_t dir_user[MAX_PATH];
  uint16_t dir_temp[MAX_PATH];
  sense_proc procs[SENSE_MAX_PROCS];
  int nprocs;
  int handles;
  int baseline_done;
  int caps_snap;
  int caps_tcp;
  uint32_t self_pid;
  uint32_t last_snap;
  uint32_t last_io;
  uint32_t last_tcp;
  uint16_t seq;
  rg_qip_t qip;
  rg_qip64_t qip64;
  rg_read64_t read64;
  int os64;
  unsigned char tcp_static[SENSE_TCP_STATIC];
  unsigned char *tcp_dyn;
  uint32_t tcp_cap;
  rg_rank_item rank_items[SENSE_MAX_PROCS];
  rg_rank_out rank_out[RG_MAX_SUSPECTS];
  sense_llm_seen llm_seen[SENSE_LLM_SEEN];
  int n_llm_seen;
} sense_state;

/* 큰 판은 한 번만 힙에 둔다. 64KB 를 넘는 정적 판은 PE 파일에 그대로 실린다. */
static sense_state *Sp;
#define S (*Sp)

static int u16len(const uint16_t *s) {
  int n = 0;
  while (s[n]) n++;
  return n;
}

static void u16copy(uint16_t *d, const uint16_t *s, int cap) {
  int i = 0;
  if (cap <= 0) return;
  while (s[i] && i < cap - 1) { d[i] = s[i]; i++; }
  d[i] = 0;
}

static int u16sep(uint16_t c) { return c == (uint16_t)'\\' || c == (uint16_t)'/'; }

static int has_sep16(const uint16_t *s) {
  int i;
  for (i = 0; s[i]; i++) if (u16sep(s[i])) return 1;
  return 0;
}

static void image_base(const uint16_t *path, uint16_t *out, int cap) {
  int i = 0, start = 0, k = 0;
  while (path[i]) {
    if (u16sep(path[i])) start = i + 1;
    i++;
  }
  while (path[start] && k < cap - 1) out[k++] = path[start++];
  out[k] = 0;
}

static void use_image_cmd(sense_proc *p) {
  uint16_t base[SENSE_IMAGE_CAP];
  image_base(p->image, base, SENSE_IMAGE_CAP);
  u16copy(p->cmd, base, SENSE_CMD_CAP);
}

static void log_pid(rg_host *h, const char *tag, uint32_t pid) {
  char b[96];
  wsprintfA(b, "%s %u", tag, (unsigned)pid);
  rg_host_log(h, b);
}

static void push_event(rg_host *h, uint32_t now, uint8_t kind, uint8_t src, uint32_t pid, uint16_t aux) {
  rg_event e;
  uint8_t b[RG_EVENT_SIZE];
  memset(&e, 0, sizeof e);
  e.t_ms = now;
  e.kind = kind;
  e.src = src;
  e.pid = pid;
  e.aux = aux;
  e.ent_head = RG_ENT_NONE;
  e.ent_max = RG_ENT_NONE;
  e.seq = S.seq++;
  rg_event_put(b, &e);
  rg_host_push(h, b);
}

static void parent_dir(uint16_t *p) {
  int n = u16len(p), i;
  while (n > 0 && u16sep(p[n - 1])) p[--n] = 0;
  for (i = n - 1; i >= 0; i--) if (u16sep(p[i])) break;
  if (i > 2) p[i] = 0;
}

static void setup_dirs(void) {
  uint16_t pf32[MAX_PATH];
  uint16_t pf64[MAX_PATH];
  DWORD drives;
  int i;

  GetWindowsDirectoryW((wchar_t *)S.dir_windows, MAX_PATH);
  GetSystemDirectoryW((wchar_t *)S.dir_system, MAX_PATH);
  pf32[0] = 0;
  pf64[0] = 0;
  GetEnvironmentVariableW(L"ProgramFiles", (wchar_t *)pf32, MAX_PATH);
  GetEnvironmentVariableW(L"ProgramFiles(x86)", (wchar_t *)S.dir_pf86, MAX_PATH);
  GetEnvironmentVariableW(L"ProgramW6432", (wchar_t *)pf64, MAX_PATH);
  if (!S.dir_pf86[0]) u16copy(S.dir_pf86, pf32, MAX_PATH);
  if (pf64[0]) u16copy(S.dir_pf, pf64, MAX_PATH);
  else u16copy(S.dir_pf, pf32, MAX_PATH);
  GetEnvironmentVariableW(L"USERPROFILE", (wchar_t *)S.dir_user, MAX_PATH);
  if (S.dir_user[0]) parent_dir(S.dir_user);
  GetTempPathW(MAX_PATH, (wchar_t *)S.dir_temp);

  S.dirs.windows = S.dir_windows;
  S.dirs.system = S.dir_system;
  S.dirs.program_files = S.dir_pf;
  S.dirs.program_files_x86 = S.dir_pf86;
  S.dirs.user_profile = S.dir_user;
  S.dirs.temp = S.dir_temp;

  drives = GetLogicalDrives();
  for (i = 0; i < 26; i++) {
    wchar_t root[4];
    UINT type;
    if ((drives & ((uint32_t)1u << (uint32_t)i)) == 0u) continue;
    root[0] = (wchar_t)('A' + i);
    root[1] = (wchar_t)':';
    root[2] = (wchar_t)'\\';
    root[3] = 0;
    type = GetDriveTypeW(root);
    if (type == DRIVE_REMOVABLE) S.dirs.removable_drives |= (uint32_t)1u << (uint32_t)i;
    else if (type == DRIVE_REMOTE) S.dirs.network_drives |= (uint32_t)1u << (uint32_t)i;
  }
}

static void resolve_nt(void) {
  HMODULE n = GetModuleHandleW(L"ntdll.dll");
  if (n) {
    S.qip = (rg_qip_t)GetProcAddress(n, "NtQueryInformationProcess");
    S.qip64 = (rg_qip64_t)GetProcAddress(n, "NtWow64QueryInformationProcess64");
    S.read64 = (rg_read64_t)GetProcAddress(n, "NtWow64ReadVirtualMemory64");
  }
  {
    BOOL wow = FALSE;
    if (IsWow64Process(GetCurrentProcess(), &wow) && wow) S.os64 = 1;
  }
}

static uint16_t get16(const unsigned char *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get32(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const unsigned char *p) {
  return (uint64_t)get32(p) | ((uint64_t)get32(p + 4) << 32);
}

static int read_mem32(HANDLE h, uint32_t addr, void *buf, uint32_t len) {
  SIZE_T got = 0;
  if (addr == 0u || len == 0u) return 0;
  if (!ReadProcessMemory(h, (LPCVOID)(ULONG_PTR)addr, buf, (SIZE_T)len, &got)) return 0;
  return got == (SIZE_T)len;
}

static int read_mem64(HANDLE h, uint64_t addr, void *buf, uint32_t len) {
  ULONGLONG got = 0;
  LONG st;
  if (!S.read64 || addr == 0u || len == 0u) return 0;
  st = S.read64(h, addr, buf, (ULONGLONG)len, &got);
  return st >= 0 && got == (ULONGLONG)len;
}

static int read_str32(HANDLE h, uint32_t len, uint32_t addr, uint16_t *out, int cap) {
  SIZE_T got = 0;
  if (len == 0u || addr == 0u) { out[0] = 0; return 0; }
  if (len > (uint32_t)(cap - 1) * 2u) len = (uint32_t)(cap - 1) * 2u;
  if (!ReadProcessMemory(h, (LPCVOID)(ULONG_PTR)addr, out, (SIZE_T)len, &got) || got == 0u) {
    out[0] = 0;
    return 0;
  }
  if (got > (SIZE_T)(cap - 1) * 2u) got = (SIZE_T)(cap - 1) * 2u;
  out[got / 2u] = 0;
  return 1;
}

static int read_str64(HANDLE h, uint32_t len, uint64_t addr, uint16_t *out, int cap) {
  ULONGLONG got = 0;
  LONG st;
  if (len == 0u || addr == 0u || !S.read64) { out[0] = 0; return 0; }
  if (len > (uint32_t)(cap - 1) * 2u) len = (uint32_t)(cap - 1) * 2u;
  st = S.read64(h, addr, out, (ULONGLONG)len, &got);
  if (st < 0 || got == 0u) { out[0] = 0; return 0; }
  if (got > (ULONGLONG)(cap - 1) * 2u) got = (ULONGLONG)(cap - 1) * 2u;
  out[got / 2u] = 0;
  return 1;
}

static int try_peb32(sense_proc *p, HANDLE h) {
  rg_pbi32 pbi;
  ULONG got = 0;
  unsigned char params[0x48];
  uint16_t img[SENSE_IMAGE_CAP];
  uint16_t cmd[SENSE_CMD_CAP];
  uint32_t params_addr, img_len, cmd_len, img_buf, cmd_buf;
  LONG st;

  if (!S.qip) return 0;
  st = S.qip(h, 0, &pbi, (ULONG)sizeof pbi, &got);
  if (st < 0 || pbi.peb == 0u) return 0;
  if (!read_mem32(h, pbi.peb + 0x10u, &params_addr, 4)) return 0;
  if (!read_mem32(h, params_addr, params, (uint32_t)sizeof params)) return 0;
  img_len = get16(params + 0x38);
  img_buf = get32(params + 0x3C);
  cmd_len = get16(params + 0x40);
  cmd_buf = get32(params + 0x44);
  if (read_str32(h, img_len, img_buf, img, SENSE_IMAGE_CAP)) {
    u16copy(p->image, img, SENSE_IMAGE_CAP);
  }
  if (!read_str32(h, cmd_len, cmd_buf, cmd, SENSE_CMD_CAP)) return 0;
  u16copy(p->cmd, cmd, SENSE_CMD_CAP);
  return 1;
}

static int try_peb64(sense_proc *p, HANDLE h) {
  rg_pbi64 pbi;
  ULONG got = 0;
  unsigned char params[0x80];
  uint16_t img[SENSE_IMAGE_CAP];
  uint16_t cmd[SENSE_CMD_CAP];
  uint64_t params_addr, img_buf, cmd_buf;
  uint32_t img_len, cmd_len;
  LONG st;

  if (!S.qip64 || !S.read64) return 0;
  st = S.qip64(h, 0, &pbi, (ULONG)sizeof pbi, &got);
  if (st < 0 || pbi.peb == 0u) return 0;
  if (!read_mem64(h, pbi.peb + 0x20ull, &params_addr, 8)) return 0;
  if (!read_mem64(h, params_addr, params, (uint32_t)sizeof params)) return 0;
  img_len = get16(params + 0x60);
  img_buf = get64(params + 0x68);
  cmd_len = get16(params + 0x70);
  cmd_buf = get64(params + 0x78);
  if (read_str64(h, img_len, img_buf, img, SENSE_IMAGE_CAP)) {
    u16copy(p->image, img, SENSE_IMAGE_CAP);
  }
  if (!read_str64(h, cmd_len, cmd_buf, cmd, SENSE_CMD_CAP)) return 0;
  u16copy(p->cmd, cmd, SENSE_CMD_CAP);
  return 1;
}

static int read_peb_strings(sense_proc *p, HANDLE h) {
  int is64 = 0;
  if (S.os64) {
    BOOL wow = FALSE;
    if (IsWow64Process(h, &wow)) is64 = wow ? 0 : 1;
    else is64 = 1;
  }
  if (is64) {
    if (try_peb64(p, h)) return 1;
    return try_peb32(p, h);
  }
  if (try_peb32(p, h)) return 1;
  if (S.os64 && try_peb64(p, h)) return 1;
  return 0;
}

static HANDLE open_proc(uint32_t pid) {
  HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, (DWORD)pid);
  if (!h) h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, (DWORD)pid);
  return h;
}

static sense_proc *find_proc(uint32_t pid) {
  int i;
  for (i = 0; i < S.nprocs; i++) if (S.procs[i].pid == pid) return &S.procs[i];
  return NULL;
}

static void match_cmd(rg_host *h, sense_proc *p, uint32_t now) {
  int n = rg_cmd_inhibit(p->cmd);
  if (n > 0) {
    push_event(h, now, (uint8_t)RG_EV_CMD_INHIBIT, (uint8_t)RG_SRC_PROC, p->pid, (uint16_t)n);
    rg_host_note_cmd(h, (const wchar_t *)p->cmd);
  }
}

static sense_proc *add_proc(rg_host *h, const PROCESSENTRY32W *pe, uint32_t now, int baseline) {
  sense_proc *p;
  int i;
  HANDLE ph = NULL;

  if (S.nprocs >= SENSE_MAX_PROCS) return NULL;
  p = &S.procs[S.nprocs++];
  memset(p, 0, sizeof *p);
  p->pid = (uint32_t)pe->th32ProcessID;
  p->first_seen = now;
  p->baseline = (uint8_t)(baseline ? 1 : 0);
  for (i = 0; i < SENSE_IMAGE_CAP - 1 && pe->szExeFile[i]; i++) {
    p->image[i] = (uint16_t)pe->szExeFile[i];
  }
  p->image[i] = 0;
  p->kind = rg_proc_kind(p->image, &S.dirs);

  if (baseline) {
    p->cmd_state = 2;
    p->cmd_tries = 4;
    return p;
  }

  ph = open_proc(p->pid);
  if (ph) {
    FILETIME ct, a, b, c;
    if (GetProcessTimes(ph, &ct, &a, &b, &c)) {
      p->create_lo = (uint32_t)ct.dwLowDateTime;
      p->create_hi = (uint32_t)ct.dwHighDateTime;
    }
    if (read_peb_strings(p, ph)) {
      p->cmd_state = 1;
      if (!p->cmd[0]) use_image_cmd(p);
    } else {
      p->cmd_state = 0;
      p->cmd_tries = 1;
    }
    if (S.handles < SENSE_MAX_HANDLES) {
      p->io = ph;
      S.handles++;
    } else {
      CloseHandle(ph);
    }
  } else {
    p->cmd_state = 2;
    p->cmd_tries = 4;
    use_image_cmd(p);
    log_pid(h, "RG INFO cmdline", p->pid);
  }

  p->kind = rg_proc_kind(p->image, &S.dirs);
  push_event(h, now, (uint8_t)RG_EV_PROC_START, (uint8_t)RG_SRC_PROC, p->pid, p->kind);
  if (p->cmd_state == 1) match_cmd(h, p, now);
  return p;
}

static void remove_proc(int i) {
  if (S.procs[i].io) {
    CloseHandle(S.procs[i].io);
    S.handles--;
  }
  S.nprocs--;
  if (i < S.nprocs) S.procs[i] = S.procs[S.nprocs];
}

static int snapshot(rg_host *h, uint32_t now, int baseline) {
  static PROCESSENTRY32W pe;
  HANDLE sn;
  int i, ok = 0;

  sn = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (sn == INVALID_HANDLE_VALUE) return -1;
  for (i = 0; i < S.nprocs; i++) S.procs[i].seen = 0;
  pe.dwSize = (DWORD)sizeof(pe);
  if (Process32FirstW(sn, &pe)) {
    ok = 1;
    do {
      sense_proc *p;
      if (pe.th32ProcessID == 0u) continue;
      p = find_proc((uint32_t)pe.th32ProcessID);
      if (!p) {
        p = add_proc(h, &pe, now, baseline);
        if (!p) continue;
      }
      p->seen = 1;
    } while (Process32NextW(sn, &pe));
  }
  CloseHandle(sn);
  if (!ok) return -1;

  for (i = S.nprocs - 1; i >= 0; i--) {
    if (!S.procs[i].seen) {
      if (!baseline) {
        push_event(h, now, (uint8_t)RG_EV_PROC_EXIT, (uint8_t)RG_SRC_PROC, S.procs[i].pid, 0);
      }
      remove_proc(i);
    }
  }
  return 0;
}

static void retry_cmds(rg_host *h, uint32_t now) {
  int i;
  for (i = 0; i < S.nprocs; i++) {
    sense_proc *p = &S.procs[i];
    HANDLE ph;
    int temp = 0;
    if (p->baseline || p->cmd_state != 0 || p->cmd_tries >= 4u) continue;
    ph = p->io;
    if (!ph) {
      ph = open_proc(p->pid);
      temp = 1;
    }
    if (!ph) {
      p->cmd_tries = 4;
      p->cmd_state = 2;
      use_image_cmd(p);
      log_pid(h, "RG INFO cmdline", p->pid);
      continue;
    }
    if (read_peb_strings(p, ph)) {
      p->cmd_state = 1;
      if (!p->cmd[0]) use_image_cmd(p);
      p->kind = rg_proc_kind(p->image, &S.dirs);
      match_cmd(h, p, now);
    } else {
      p->cmd_tries++;
      if (p->cmd_tries >= 4u) {
        p->cmd_state = 2;
        use_image_cmd(p);
        log_pid(h, "RG INFO cmdline", p->pid);
      }
    }
    if (temp) {
      if (!p->io && S.handles < SENSE_MAX_HANDLES) {
        p->io = ph;
        S.handles++;
      } else {
        CloseHandle(ph);
      }
    }
  }
}

static uint32_t proc_age_s(const sense_proc *p, uint32_t now, uint64_t now100) {
  if (p->create_lo || p->create_hi) {
    uint64_t crt = (uint64_t)p->create_lo | ((uint64_t)p->create_hi << 32);
    if (now100 > crt) {
      uint64_t sec = (now100 - crt) / 10000000ull;
      if (sec > 86400ull) sec = 86400ull;
      return (uint32_t)sec;
    }
    return 0;
  }
  {
    uint32_t sec = (now - p->first_seen) / 1000u;
    if (sec > 86400u) sec = 86400u;
    return sec;
  }
}

static void ensure_io(sense_proc *p) {
  HANDLE ph;
  if (p->io || p->io_denied || S.handles >= SENSE_MAX_HANDLES) return;
  ph = open_proc(p->pid);
  if (!ph) {
    p->io_denied = 1;
    return;
  }
  p->io = ph;
  S.handles++;
  if (!has_sep16(p->image)) {
    wchar_t path[MAX_PATH];
    DWORD n = GetModuleFileNameExW(ph, NULL, path, MAX_PATH);
    if (n > 0u && n < MAX_PATH) {
      int i;
      for (i = 0; i < (int)n; i++) p->image[i] = (uint16_t)path[i];
      p->image[n] = 0;
      p->kind = rg_proc_kind(p->image, &S.dirs);
    }
  }
}

static void io_poll(rg_host *h, uint32_t now) {
  FILETIME ft;
  uint64_t now100;
  int i, k, nitems = 0, n, ns = 0;
  rg_suspect sus[RG_MAX_SUSPECTS];

  GetSystemTimeAsFileTime(&ft);
  now100 = (uint64_t)ft.dwLowDateTime | ((uint64_t)ft.dwHighDateTime << 32);

  for (i = 0; i < S.nprocs; i++) {
    sense_proc *p = &S.procs[i];
    IO_COUNTERS ioc;
    rg_rank_item *ri;

    ensure_io(p);
    if (!p->io) continue;
    if ((!p->create_lo && !p->create_hi)) {
      FILETIME ct, a, b, c;
      if (GetProcessTimes(p->io, &ct, &a, &b, &c)) {
        p->create_lo = (uint32_t)ct.dwLowDateTime;
        p->create_hi = (uint32_t)ct.dwHighDateTime;
      }
    }
    if (GetProcessIoCounters(p->io, &ioc)) {
      uint64_t cur = (uint64_t)ioc.WriteTransferCount;
      if (p->io_have_prev) {
        uint64_t d = cur >= p->io_prev ? cur - p->io_prev : 0u;
        p->io_hist[p->io_hist_pos] = d;
        p->io_hist_pos = (uint8_t)((p->io_hist_pos + 1u) % RG_RANK_HIST);
        if (p->io_hist_n < RG_RANK_HIST) p->io_hist_n++;
      }
      p->io_prev = cur;
      p->io_have_prev = 1;
    }
    if (nitems < SENSE_MAX_PROCS) {
      ri = &S.rank_items[nitems++];
      ri->pid = p->pid;
      ri->age_s = proc_age_s(p, now, now100);
      ri->loc = (int)(p->kind & 0x00FFu);
      image_base(p->image, ri->image, 64);
      ri->n_samples = p->io_hist_n;
      for (k = 0; k < RG_RANK_HIST; k++) ri->wr_bytes[k] = p->io_hist[k];
    }
  }

  n = rg_rank(S.rank_items, nitems, S.self_pid, S.rank_out, RG_MAX_SUSPECTS);
  for (i = 0; i < n; i++) {
    if (S.rank_out[i].wr_kbps < 64u) continue;
    sus[ns].pid = S.rank_out[i].pid;
    sus[ns].age_s = S.rank_out[i].age_s;
    sus[ns].wr_kbps = S.rank_out[i].wr_kbps > 1000000u ? 1000000u : S.rank_out[i].wr_kbps;
    sus[ns].loc = S.rank_out[i].loc;
    for (k = 0; k < 63 && S.rank_out[i].image[k]; k++) {
      sus[ns].image[k] = (wchar_t)S.rank_out[i].image[k];
    }
    sus[ns].image[k] = 0;
    ns++;
  }
  rg_host_set_suspects(h, sus, ns);
}

static int addr_ok(DWORD a) {
  unsigned b0 = (unsigned)(a & 0xFFu);
  unsigned b1 = (unsigned)((a >> 8) & 0xFFu);
  unsigned b2 = (unsigned)((a >> 16) & 0xFFu);
  unsigned b3 = (unsigned)((a >> 24) & 0xFFu);
  if (b0 == 127u && b1 == 0u && b2 == 0u && b3 == 1u) return 1;
  if (b0 == 10u) return 1;
  if (b0 == 172u && b1 >= 16u && b1 <= 31u) return 1;
  if (b0 == 192u && b1 == 168u) return 1;
  return 0;
}

static int port_needs_runtime(uint16_t port) {
  return port == 11434u || port == 1234u || port == 8080u;
}

static int llm_seen(uint32_t pid, uint16_t port) {
  sense_proc *p = find_proc(pid);
  int i;
  if (p) {
    for (i = 0; i < (int)p->n_llm; i++) if (p->llm_ports[i] == port) return 1;
    if (p->n_llm >= SENSE_LLM_PORTS) return 1;
    p->llm_ports[p->n_llm++] = port;
    return 0;
  }
  for (i = 0; i < S.n_llm_seen; i++) {
    if (S.llm_seen[i].pid == pid && S.llm_seen[i].port == (uint32_t)port) return 1;
  }
  if (S.n_llm_seen >= SENSE_LLM_SEEN) return 1;
  S.llm_seen[S.n_llm_seen].pid = pid;
  S.llm_seen[S.n_llm_seen].port = (uint32_t)port;
  S.n_llm_seen++;
  return 0;
}

static void tcp_poll(rg_host *h, uint32_t now) {
  DWORD size;
  DWORD r;
  unsigned char *buf;
  MIB_TCPTABLE_OWNER_PID *tbl;
  DWORD i;

  if (S.tcp_dyn) {
    buf = S.tcp_dyn;
    size = S.tcp_cap;
  } else {
    buf = S.tcp_static;
    size = (DWORD)sizeof S.tcp_static;
  }
  r = GetExtendedTcpTable(buf, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
  if (r == ERROR_INSUFFICIENT_BUFFER) {
    unsigned char *nb = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)size);
    if (!nb) return;
    if (S.tcp_dyn) HeapFree(GetProcessHeap(), 0, S.tcp_dyn);
    S.tcp_dyn = nb;
    S.tcp_cap = (uint32_t)size;
    buf = nb;
    r = GetExtendedTcpTable(buf, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
  }
  if (r != NO_ERROR) return;
  if (!S.caps_tcp) {
    rg_host_add_caps(h, 64);
    S.caps_tcp = 1;
  }

  tbl = (MIB_TCPTABLE_OWNER_PID *)buf;
  for (i = 0; i < tbl->dwNumEntries; i++) {
    MIB_TCPROW_OWNER_PID *row = &tbl->table[i];
    uint16_t lp, rp, port = 0;
    sense_proc *p;
    int runtime;

    if (row->dwState != MIB_TCP_STATE_ESTAB) continue;
    lp = (uint16_t)row->dwLocalPort;
    rp = (uint16_t)row->dwRemotePort;
    lp = (uint16_t)((uint16_t)(lp << 8) | (uint16_t)(lp >> 8));
    rp = (uint16_t)((uint16_t)(rp << 8) | (uint16_t)(rp >> 8));

    if (addr_ok(row->dwRemoteAddr) && rg_llm_port(rp)) port = rp;
    else if (addr_ok(row->dwLocalAddr) && rg_llm_port((uint16_t)lp)) port = lp;
    if (!port) continue;

    p = find_proc((uint32_t)row->dwOwningPid);
    runtime = p && (p->kind & RG_PROC_LLM_RUNTIME) != 0u;
    if (port_needs_runtime(port) && !runtime) continue;
    if (llm_seen((uint32_t)row->dwOwningPid, port)) continue;
    push_event(h, now, (uint8_t)RG_EV_NET_LLM, (uint8_t)RG_SRC_NET, (uint32_t)row->dwOwningPid, port);
  }
}

static int sense_init(rg_host *h) {
  uint32_t now;

  Sp = (sense_state *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)sizeof(sense_state));
  if (!Sp) return 1;
  S.self_pid = (uint32_t)GetCurrentProcessId();
  setup_dirs();
  resolve_nt();
  now = (uint32_t)GetTickCount();
  S.last_snap = now;
  S.last_io = now;
  S.last_tcp = now;

  if (snapshot(h, now, 1) == 0) {
    S.baseline_done = 1;
    if (!S.caps_snap) {
      rg_host_add_caps(h, 32);
      S.caps_snap = 1;
    }
  }
  tcp_poll(h, now);
  return 0;
}

static void sense_tick(rg_host *h, uint32_t now) {
  /* 조용할 때는 절반만 본다. 구형 PC 에서 쉬는 동안 쓰는 CPU 를 줄인다 */
  uint32_t calm;
  if (!Sp) return;
  calm = rg_host_incident(h)->level == 0 ? 2u : 1u;
  if (!S.baseline_done) {
    if (snapshot(h, now, 1) == 0) {
      S.baseline_done = 1;
      if (!S.caps_snap) {
        rg_host_add_caps(h, 32);
        S.caps_snap = 1;
      }
    }
  } else if (now - S.last_snap >= 250u * calm) {
    S.last_snap = now;
    if (snapshot(h, now, 0) == 0 && !S.caps_snap) {
      rg_host_add_caps(h, 32);
      S.caps_snap = 1;
    }
  }

  retry_cmds(h, now);

  if (now - S.last_io >= 1000u * calm) {
    S.last_io = now;
    io_poll(h, now);
  }
  if (now - S.last_tcp >= 2000u * calm) {
    S.last_tcp = now;
    tcp_poll(h, now);
  }
}

static void sense_shutdown(rg_host *h) {
  int i;
  (void)h;
  if (!Sp) return;
  for (i = 0; i < S.nprocs; i++) {
    if (S.procs[i].io) CloseHandle(S.procs[i].io);
  }
  if (S.tcp_dyn) HeapFree(GetProcessHeap(), 0, S.tcp_dyn);
  HeapFree(GetProcessHeap(), 0, Sp);
  Sp = NULL;
}

const rg_module rg_mod_sense = {
  "sense",
  sense_init,
  sense_tick,
  NULL,
  sense_shutdown
};