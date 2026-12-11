#include "agent.h"
#include <psapi.h>

void rg_log_init(rg_host *h) {
  h->log_head = 0;
  h->log_count = 0;
}

static void stdout_write(const char *p, uint32_t n) {
  HANDLE o = GetStdHandle(STD_OUTPUT_HANDLE);
  DWORD wrote;
  if (o == NULL || o == INVALID_HANDLE_VALUE) return;
  WriteFile(o, p, n, &wrote, NULL);
}

void rg_out_line(rg_host *h, const char *line, int force_stdout) {
  int n = (int)strlen(line);
  int slot;
  if (n > RG_LOG_LINE - 1) n = RG_LOG_LINE - 1;
  slot = h->log_head;
  memcpy(h->log_ring[slot], line, (size_t)n);
  h->log_ring[slot][n] = 0;
  h->log_len[slot] = (uint16_t)n;
  h->log_head = (slot + 1) % RG_LOG_LINES;
  if (h->log_count < RG_LOG_LINES) h->log_count++;
  if (force_stdout || h->cfg.log_stdout) {
    char tmp[RG_LOG_LINE + 2];
    memcpy(tmp, line, (size_t)n);
    tmp[n] = '\n';
    stdout_write(tmp, (uint32_t)n + 1u);
  }
}

void rg_host_log(rg_host *h, const char *utf8_line) {
  if (utf8_line == NULL) return;
  rg_out_line(h, utf8_line, 0);
}

void rg_out_ready(rg_host *h, uint32_t now) {
  char line[96];
  int p = 0;
  p = rg_app(line, p, "RG READY roots=");
  p = rg_app_u32(line, p, (uint32_t)h->nroots_open);
  p = rg_app(line, p, " tick=");
  p = rg_app_u32(line, p, now);
  if (h->cfg.auto_stop_sec > 0) { /* 자동 멈춤을 켠 PC 인지 기록에서 바로 보이게 */
    p = rg_app(line, p, " auto=");
    p = rg_app_u32(line, p, (uint32_t)h->cfg.auto_stop_sec);
  }
  rg_out_line(h, line, 1);
}

void rg_out_level(rg_host *h, uint32_t now) {
  char line[256];
  int p = 0, i;
  p = rg_app(line, p, "RG LEVEL ");
  p = rg_app_u32(line, p, (uint32_t)h->verdict.level);
  p = rg_app(line, p, " wall=");
  p = rg_app_u64(line, p, rg_wall_ms());
  p = rg_app(line, p, " tick=");
  p = rg_app_u32(line, p, now);
  p = rg_app(line, p, " total=");
  p = rg_app_u32(line, p, (uint32_t)h->verdict.total);
  p = rg_app(line, p, " strong=");
  p = rg_app_u32(line, p, (uint32_t)h->verdict.strong);
  p = rg_app(line, p, " fam=");
  for (i = 0; i < 9; i++) {
    if (i) p = rg_app(line, p, ",");
    p = rg_app_u32(line, p, (uint32_t)h->verdict.fam[i]);
  }
  p = rg_app(line, p, " files=");
  p = rg_app_u32(line, p, h->inc.files_est);
  rg_out_line(h, line, 1);
}

void rg_out_self(rg_host *h, uint32_t now) {
  PROCESS_MEMORY_COUNTERS pmc;
  IO_COUNTERS io;
  FILETIME ct, et, kt, ut;
  uint64_t cpu = 0, iokb = 0, priv = 0;
  char line[192];
  int p = 0;
  (void)now;
  memset(&pmc, 0, sizeof pmc);
  pmc.cb = sizeof pmc;
  if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof pmc)) priv = (uint64_t)pmc.PagefileUsage;
  if (GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt, &ut)) {
    uint64_t k = ((uint64_t)kt.dwHighDateTime << 32) | kt.dwLowDateTime;
    uint64_t u = ((uint64_t)ut.dwHighDateTime << 32) | ut.dwLowDateTime;
    cpu = (k + u) / 10000ULL;
  }
  memset(&io, 0, sizeof io);
  if (GetProcessIoCounters(GetCurrentProcess(), &io)) iokb = (io.ReadTransferCount + io.WriteTransferCount) >> 10;
  p = rg_app(line, p, "RG SELF priv_kb=");
  p = rg_app_u64(line, p, priv >> 10);
  p = rg_app(line, p, " cpu_ms=");
  p = rg_app_u64(line, p, cpu);
  p = rg_app(line, p, " io_kb=");
  p = rg_app_u64(line, p, iokb);
  p = rg_app(line, p, " events=");
  p = rg_app_u32(line, p, h->events);
  p = rg_app(line, p, " dropped=");
  p = rg_app_u32(line, p, h->dropped);
  p = rg_app(line, p, " handles=");
  p = rg_app_u32(line, p, h->handle_count);
  rg_out_line(h, line, 1);
}