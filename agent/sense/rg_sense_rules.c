#include "rg_sense_rules.h"
#include <stddef.h>

#define CMD_BUF 4096
#define TOK_MAX 48
#define TOK_CAP 260

typedef struct {
  uint16_t s[TOK_CAP];
  int end; /* 원본에서 토큰이 끝난 자리 */
} rg_tok;

static uint16_t low(uint16_t c) {
  return c >= (uint16_t)'A' && c <= (uint16_t)'Z' ? (uint16_t)(c + (uint16_t)32) : c;
}

static int sep(uint16_t c) { return c == (uint16_t)'\\' || c == (uint16_t)'/'; }

static int slen16(const uint16_t *s) {
  int n = 0;
  while (s[n]) n++;
  return n;
}

static void copy16(uint16_t *d, const uint16_t *s, int cap) {
  int i = 0;
  if (cap <= 0) return;
  while (s[i] && i < cap - 1) { d[i] = s[i]; i++; }
  d[i] = 0;
}

static int eq_lit(const uint16_t *s, const char *lit) {
  int i = 0;
  while (lit[i]) {
    if (low(s[i]) != (uint16_t)(unsigned char)lit[i]) return 0;
    i++;
  }
  return s[i] == 0;
}

static int starts_lit(const uint16_t *s, const char *lit) {
  int i = 0;
  while (lit[i]) {
    if (low(s[i]) != (uint16_t)(unsigned char)lit[i]) return 0;
    i++;
  }
  return 1;
}

static int has_sub(const uint16_t *s, const char *sub) {
  int i = 0, j;
  if (!sub[0]) return 1;
  while (s[i]) {
    j = 0;
    while (sub[j] && low(s[i + j]) == (uint16_t)(unsigned char)sub[j]) j++;
    if (!sub[j]) return 1;
    i++;
  }
  return 0;
}

static int has_tok(const rg_tok *t, int n, const char *lit) {
  int i;
  for (i = 1; i < n; i++) if (eq_lit(t[i].s, lit)) return 1;
  return 0;
}

static int has_sub_tok(const rg_tok *t, int n, const char *sub) {
  int i;
  for (i = 1; i < n; i++) if (has_sub(t[i].s, sub)) return 1;
  return 0;
}

static void normalize_cmd(const uint16_t *in, uint16_t *out) {
  int i = 0, o = 0;
  if (!in) { out[0] = 0; return; }
  while (in[i] && o < CMD_BUF - 1) {
    uint16_t c = in[i++];
    if (c == (uint16_t)'^' && in[i]) c = in[i++];
    out[o++] = c;
  }
  out[o] = 0;
}

static int tokenize(const uint16_t *s, rg_tok *t, int max) {
  int i = 0, n = 0;
  while (s[i]) {
    int o = 0, q = 0;
    while (s[i] == (uint16_t)' ' || s[i] == (uint16_t)'\t') i++;
    if (!s[i] || n >= max) break;
    while (s[i]) {
      uint16_t c = s[i];
      if (c == (uint16_t)'"') { q ^= 1; i++; continue; }
      if (c == (uint16_t)'\\' && s[i + 1] == (uint16_t)'"') {
        if (o < TOK_CAP - 1) t[n].s[o++] = (uint16_t)'"';
        i += 2;
        continue;
      }
      if ((c == (uint16_t)' ' || c == (uint16_t)'\t') && !q) break;
      if (o < TOK_CAP - 1) t[n].s[o++] = c;
      i++;
    }
    t[n].s[o] = 0;
    t[n].end = i;
    n++;
    while (s[i] == (uint16_t)' ' || s[i] == (uint16_t)'\t') i++;
  }
  return n;
}

static int match_quote(const uint16_t *s, int n) {
  int i = 1;
  while (i < n) {
    if (s[i] == (uint16_t)'\\' && i + 1 < n && s[i + 1] == (uint16_t)'"') { i += 2; continue; }
    if (s[i] == (uint16_t)'"') return i;
    i++;
  }
  return -1;
}

static int has_exe_between(const uint16_t *s, int a, int b) {
  int i;
  for (i = a; i + 4 <= b; i++) {
    if (low(s[i]) == (uint16_t)'.' && low(s[i + 1]) == (uint16_t)'e' &&
        low(s[i + 2]) == (uint16_t)'x' && low(s[i + 3]) == (uint16_t)'e') return 1;
  }
  return 0;
}

/* cmd /c 뒤의 따옴표 한 겹을 cmd 규칙에 가깝게 벗긴다. */
static void strip_outer(uint16_t *s) {
  int n = slen16(s), close, i, lead = 0;
  while (s[lead] == (uint16_t)' ' || s[lead] == (uint16_t)'\t') lead++;
  if (lead > 0) {
    for (i = 0; s[lead]; i++, lead++) s[i] = s[lead];
    s[i] = 0;
    n = i;
  }
  while (n > 0 && (s[n - 1] == (uint16_t)' ' || s[n - 1] == (uint16_t)'\t')) s[--n] = 0;
  if (n < 2 || s[0] != (uint16_t)'"') return;
  close = match_quote(s, n);
  if (s[n - 1] == (uint16_t)'"') {
    if (s[1] == (uint16_t)'"' || close == n - 1 || (close > 0 && !has_exe_between(s, 1, close))) {
      for (i = 0; i < n - 2; i++) s[i] = s[i + 1];
      s[n - 2] = 0;
    }
    return;
  }
  /* cmd 의 옛 규칙: 첫 따옴표를 떼고 줄의 마지막 따옴표를 지운다. */
  if (close > 0 && !has_exe_between(s, 1, close)) {
    for (i = 0; i < n - 1; i++) s[i] = s[i + 1];
    s[n - 1] = 0;
    for (i = n - 2; i > 0; i--) if (s[i] == (uint16_t)'"') break;
    if (i > 0) {
      for (; s[i]; i++) s[i] = s[i + 1];
    }
  }
}

static void basename_noext(const uint16_t *path, uint16_t *out, int cap) {
  int i = 0, start = 0, n, k = 0;
  while (path[i]) {
    if (sep(path[i])) start = i + 1;
    i++;
  }
  n = i;
  if (n - start >= 4) {
    const uint16_t *e = path + n - 4;
    if (low(e[0]) == (uint16_t)'.' &&
        ((low(e[1]) == (uint16_t)'e' && low(e[2]) == (uint16_t)'x' && low(e[3]) == (uint16_t)'e') ||
         (low(e[1]) == (uint16_t)'c' && low(e[2]) == (uint16_t)'o' && low(e[3]) == (uint16_t)'m'))) {
      n -= 4;
    }
  }
  while (start < n && k < cap - 1) out[k++] = low(path[start++]);
  out[k] = 0;
}

static int is_script_host(const uint16_t *p) {
  return eq_lit(p, "wscript") || eq_lit(p, "cscript") || eq_lit(p, "mshta") ||
         eq_lit(p, "powershell") || eq_lit(p, "pwsh") || eq_lit(p, "python") ||
         eq_lit(p, "pythonw") || eq_lit(p, "node");
}

static int is_llm_name(const uint16_t *p) {
  if (eq_lit(p, "ollama") || eq_lit(p, "llama-server") || eq_lit(p, "llama-cli") ||
      eq_lit(p, "lm studio") || eq_lit(p, "koboldcpp") || eq_lit(p, "gpt4all") ||
      eq_lit(p, "jan") || eq_lit(p, "localai")) return 1;
  return starts_lit(p, "text-generation");
}

static int path_prefix(const uint16_t *path, const uint16_t *dir) {
  int i = 0;
  if (!dir || !dir[0]) return 0;
  while (dir[i]) {
    if (sep(path[i]) && sep(dir[i])) { i++; continue; }
    if (low(path[i]) != low(dir[i])) return 0;
    i++;
  }
  if (i > 0 && sep(dir[i - 1])) return 1;
  return path[i] == 0 || sep(path[i]);
}

static int drive_index(const uint16_t *p) {
  uint16_t c;
  if (p[0] == 0 || p[1] != (uint16_t)':') return -1;
  c = low(p[0]);
  if (c < (uint16_t)'a' || c > (uint16_t)'z') return -1;
  return (int)c - (int)(uint16_t)'a';
}

uint16_t rg_proc_kind(const uint16_t *image_path, const rg_sense_dirs *dirs) {
  static const uint16_t empty[1] = { 0 };
  uint16_t base[80];
  uint16_t flags = 0;
  const uint16_t *p = image_path ? image_path : empty;
  int loc = RG_LOC_UNKNOWN;

  basename_noext(p, base, 80);
  if (is_script_host(base)) flags = (uint16_t)(flags | RG_PROC_SCRIPT_HOST);
  if (is_llm_name(base)) flags = (uint16_t)(flags | RG_PROC_LLM_RUNTIME);
  if (!p[0]) return flags;

  if (p[0] == (uint16_t)'\\' && p[1] == (uint16_t)'\\') {
    if (p[2] == (uint16_t)'?' && p[3] == (uint16_t)'\\' && !starts_lit(p + 4, "unc")) {
      p += 4;
    } else {
      return (uint16_t)(flags | (uint16_t)RG_LOC_NETWORK);
    }
  }

  if (dirs) {
    int d;
    if (path_prefix(p, dirs->temp)) {
      loc = RG_LOC_TEMP;
    } else {
      d = drive_index(p);
      if (d >= 0 && (dirs->removable_drives & ((uint32_t)1u << (uint32_t)d)) != 0u) {
        loc = RG_LOC_REMOVABLE;
      } else if (d >= 0 && (dirs->network_drives & ((uint32_t)1u << (uint32_t)d)) != 0u) {
        loc = RG_LOC_NETWORK;
      } else if (path_prefix(p, dirs->windows) || path_prefix(p, dirs->system)) {
        loc = RG_LOC_SYSTEM;
      } else if (path_prefix(p, dirs->program_files) || path_prefix(p, dirs->program_files_x86)) {
        loc = RG_LOC_PROGRAM_FILES;
      } else if (path_prefix(p, dirs->user_profile)) {
        loc = RG_LOC_USER;
      }
    }
  }
  return (uint16_t)(flags | (uint16_t)loc);
}

int rg_llm_port(uint16_t port) {
  switch (port) {
    case 11434: case 1234: case 8080:
    case 5001: case 4891: case 1337:
      return 1;
    default:
      return 0;
  }
}

static int looks_like_command(const uint16_t *s) {
  static const char *const names[] = {
    "vssadmin", "wmic", "wbadmin", "bcdedit", "diskshadow", "wevtutil", "fsutil",
    "cipher", "manage-bde", "net", "net1", "sc", "taskkill", "reagentc", "schtasks", "cmd",
    "powershell", "pwsh", "wscript", "cscript", "mshta", "python", "pythonw", "node"
  };
  uint16_t first[80];
  uint16_t base[80];
  int i = 0, k = 0;
  while (s[i] == (uint16_t)' ' || s[i] == (uint16_t)'\t') i++;
  while (s[i] && s[i] != (uint16_t)' ' && s[i] != (uint16_t)'\t' && k < 79) first[k++] = low(s[i++]);
  first[k] = 0;
  basename_noext(first, base, 80);
  for (i = 0; i < (int)(sizeof names / sizeof names[0]); i++) {
    if (eq_lit(first, names[i]) || eq_lit(base, names[i])) return 1;
  }
  return 0;
}

/* BitLocker 로 잠그는 일만. 조회(-status), 풀기(-off), 바이오스 갱신 앞의 일시 중지(-protectors -disable),
   복구 열쇠 더하기(-protectors -add)는 제조사 도구와 관리자가 늘 하는 일이라 세지 않는다 */
static int locks_disk(const rg_tok *t, int n) {
  static const char *const act[] = { "on", "lock", "changekey", "changepassword", "changepin", "forcerecovery", "fr" };
  int i, k, prot = 0, del = 0;
  for (i = 1; i < n; i++) {
    const uint16_t *s = t[i].s;
    if (s[0] != (uint16_t)'-' && s[0] != (uint16_t)'/') continue;
    for (k = 0; k < (int)(sizeof act / sizeof act[0]); k++) if (eq_lit(s + 1, act[k])) return 1;
    if (eq_lit(s + 1, "protectors")) prot = 1;
    if (eq_lit(s + 1, "delete")) del = 1;
  }
  return prot && del;
}

static int dispatch(const rg_tok *t, int n) {
  uint16_t prog[80];
  int i;

  basename_noext(t[0].s, prog, 80);

  if (eq_lit(prog, "vssadmin")) {
    if (has_tok(t, n, "delete") && has_tok(t, n, "shadows")) return 1;
    if (has_tok(t, n, "resize") && has_tok(t, n, "shadowstorage")) return 2;
    return 0;
  }
  if (eq_lit(prog, "wmic")) {
    if ((has_tok(t, n, "shadowcopy") || has_tok(t, n, "win32_shadowcopy") ||
         has_sub_tok(t, n, "shadowcopy")) && has_sub_tok(t, n, "delete")) return 3;
    return 0;
  }
  if (eq_lit(prog, "wbadmin")) {
    if (has_tok(t, n, "delete") &&
        (has_tok(t, n, "catalog") || has_tok(t, n, "systemstatebackup") || has_tok(t, n, "backup"))) return 4;
    return 0;
  }
  if (eq_lit(prog, "bcdedit")) {
    if (has_tok(t, n, "recoveryenabled") && has_tok(t, n, "no")) return 5;
    if (has_tok(t, n, "bootstatuspolicy") && has_tok(t, n, "ignoreallfailures")) return 6;
    if (has_tok(t, n, "safeboot") && !has_tok(t, n, "/deletevalue") && !has_tok(t, n, "-deletevalue")) return RG_CMD_DISK_LOCK;
    return 0;
  }
  if (eq_lit(prog, "manage-bde")) return locks_disk(t, n) ? RG_CMD_DISK_LOCK : 0;
  if (is_script_host(prog)) {
    if (has_sub_tok(t, n, "enable-bitlocker") || has_sub_tok(t, n, "lock-bitlocker") ||
        has_sub_tok(t, n, "remove-bitlockerkeyprotector") ||
        (has_sub_tok(t, n, "win32_encryptablevolume") &&
         (has_sub_tok(t, n, "protectkeywith") || has_sub_tok(t, n, "deletekeyprotector"))) ||
        (has_sub_tok(t, n, "manage-bde") && locks_disk(t, n))) return RG_CMD_DISK_LOCK;
    if (has_sub_tok(t, n, "win32_shadowcopy") &&
        (has_sub_tok(t, n, "delete") || has_sub_tok(t, n, "remove"))) return 7;
    return 0;
  }
  if (eq_lit(prog, "diskshadow")) {
    if (has_sub_tok(t, n, "delete") && has_sub_tok(t, n, "shadows")) return 8;
    return 0;
  }
  if (eq_lit(prog, "wevtutil")) {
    if (has_tok(t, n, "cl") || has_tok(t, n, "clear-log")) return 9;
    return 0;
  }
  if (eq_lit(prog, "fsutil")) {
    if (has_tok(t, n, "usn") && has_tok(t, n, "deletejournal")) return 10;
    return 0;
  }
  if (eq_lit(prog, "cipher")) {
    for (i = 1; i < n; i++) {
      if (eq_lit(t[i].s, "/w") || starts_lit(t[i].s, "/w:")) return 11;
    }
    return 0;
  }
  if (eq_lit(prog, "net") || eq_lit(prog, "net1") || eq_lit(prog, "sc") || eq_lit(prog, "taskkill")) {
    int action = 0;
    if (eq_lit(prog, "taskkill")) {
      action = has_tok(t, n, "/im") || has_tok(t, n, "/pid") || has_tok(t, n, "/fi");
    } else {
      action = has_tok(t, n, "stop") || (has_tok(t, n, "config") && (has_tok(t, n, "disabled") || has_tok(t, n, "start=disabled")));
    }
    if (!action) return 0;
    for (i = 1; i < n; i++) {
      if (has_sub(t[i].s, "vss") || has_sub(t[i].s, "sql") || has_sub(t[i].s, "veeam") ||
          has_sub(t[i].s, "backup") || has_sub(t[i].s, "wbengine")) return 12;
    }
    return 0;
  }
  if (eq_lit(prog, "reagentc")) {
    if (has_tok(t, n, "/disable") || has_tok(t, n, "disable")) return 13;
    return 0;
  }
  if (eq_lit(prog, "schtasks")) {
    int sr = 0, del = 0, chg = 0, dis = 0;
    for (i = 1; i < n; i++) {
      if (has_sub(t[i].s, "systemrestore") ||
          (has_sub(t[i].s, "system") && has_sub(t[i].s, "restore"))) sr = 1;
      if (eq_lit(t[i].s, "/delete") || eq_lit(t[i].s, "delete")) del = 1;
      if (eq_lit(t[i].s, "/change") || eq_lit(t[i].s, "change")) chg = 1;
      if (eq_lit(t[i].s, "/disable") || eq_lit(t[i].s, "disable")) dis = 1;
    }
    if (sr && (del || (chg && dis))) return 14;
    return 0;
  }
  return 0;
}

int rg_cmd_inhibit(const uint16_t *cmdline) {
  uint16_t buf_a[CMD_BUF], buf_b[CMD_BUF];
  uint16_t *cur = buf_a, *nxt = buf_b;
  rg_tok tok[TOK_MAX];
  int depth;

  if (!cmdline) return 0;
  normalize_cmd(cmdline, cur);

  for (depth = 0; depth < 4; depth++) {
    int n = tokenize(cur, tok, TOK_MAX);
    uint16_t prog[80];
    int i, wrapped = 0;

    if (n == 0) return 0;
    if (n == 1) {
      int sp = 0;
      for (i = 0; tok[0].s[i]; i++) {
        if (tok[0].s[i] == (uint16_t)' ' || tok[0].s[i] == (uint16_t)'\t') { sp = 1; break; }
      }
      if (sp) {
        uint16_t *tmp;
        copy16(nxt, tok[0].s, CMD_BUF);
        n = tokenize(nxt, tok, TOK_MAX);
        if (n == 0) return 0;
        tmp = cur; cur = nxt; nxt = tmp;
      }
    }

    basename_noext(tok[0].s, prog, 80);
    if (!eq_lit(prog, "cmd")) {
      uint16_t *tmp;
      int r = dispatch(tok, n);
      if (r || !(eq_lit(prog, "powershell") || eq_lit(prog, "pwsh"))) return r;
      /* powershell -Command "manage-bde -on C:" 처럼 다른 명령을 통째로 넘긴 것 */
      for (i = 1; i < n && !looks_like_command(tok[i].s); i++) { }
      if (i == n) return 0;
      copy16(nxt, cur + tok[i - 1].end, CMD_BUF);
      strip_outer(nxt);
      tmp = cur; cur = nxt; nxt = tmp;
      continue;
    }

    for (i = 1; i < n; i++) {
      if (eq_lit(tok[i].s, "/c") || eq_lit(tok[i].s, "/k")) {
        uint16_t *tmp;
        copy16(nxt, cur + tok[i].end, CMD_BUF);
        strip_outer(nxt);
        tmp = cur; cur = nxt; nxt = tmp;
        wrapped = 1;
        break;
      }
      if ((starts_lit(tok[i].s, "/c") || starts_lit(tok[i].s, "/k")) && tok[i].s[2] &&
          looks_like_command(tok[i].s + 2)) {
        uint16_t *tmp;
        copy16(nxt, tok[i].s + 2, CMD_BUF);
        strip_outer(nxt);
        tmp = cur; cur = nxt; nxt = tmp;
        wrapped = 1;
        break;
      }
    }
    if (!wrapped) return 0;
  }
  return 0;
}

static uint32_t rank_rate(const rg_rank_item *it) {
  uint64_t sum = 0;
  uint32_t n = it->n_samples;
  uint32_t i;
  if (n > (uint32_t)RG_RANK_HIST) n = (uint32_t)RG_RANK_HIST;
  if (n == 0u) return 0;
  for (i = 0; i < n; i++) sum += it->wr_bytes[i];
  sum /= n;
  sum >>= 10;
  if (sum > (uint64_t)0xFFFFFFFFu) return 0xFFFFFFFFu;
  return (uint32_t)sum;
}

int rg_rank(const rg_rank_item *items, int n, uint32_t self_pid, rg_rank_out *out, int max_out) {
  int k = 0, i;
  if (!items || !out || max_out <= 0) return 0;
  for (k = 0; k < max_out; k++) {
    int best = -1, j;
    uint32_t best_rate = 0;
    for (i = 0; i < n; i++) {
      uint32_t r;
      int dup = 0;
      if (items[i].pid == self_pid || items[i].pid == 0u || items[i].pid == 4u) continue;
      if (items[i].loc == RG_LOC_SYSTEM) continue;
      for (j = 0; j < k; j++) if (out[j].pid == items[i].pid) { dup = 1; break; }
      if (dup) continue;
      r = rank_rate(&items[i]);
      if (best < 0 || r > best_rate) { best = i; best_rate = r; }
    }
    if (best < 0) break;
    out[k].pid = items[best].pid;
    out[k].age_s = items[best].age_s;
    out[k].wr_kbps = best_rate;
    out[k].loc = items[best].loc;
    for (i = 0; i < 63 && items[best].image[i]; i++) out[k].image[i] = items[best].image[i];
    out[k].image[i] = 0;
  }
  return k;
}