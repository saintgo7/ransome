#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "rg_entropy.h"
#include "rg_event.h"
#include "rg_magic.h"
#include "rg_note.h"

#define CT_BITS 17u
#define CT_SIZE (1u << CT_BITS)
#define CT_MAX 65536u
#define SC_BITS 16u
#define SC_SIZE (1u << SC_BITS)
#define AS_BITS 16u
#define AS_SIZE (1u << AS_BITS)
#define COALESCE_QUIET_MS 300u
#define COALESCE_MAX_MS 1000u
#define RENAME_WAIT_MS 300u
#define SAMPLE_GAP_MS 2000u
#define SAMPLE_PER_SEC 32u
#define SAMPLE_BYTES_PER_SEC (1024u * 1024u)
#define TAIL_SCAN_MAX (66u * 1024u)

typedef struct {
  int wd;
  char *path;
} watch_ent;

typedef struct {
  char *path;
  int kind;
  uint32_t first_ms;
  uint32_t last_ms;
} pend_ent;

typedef struct {
  int cookie;
  char *path;
  uint32_t ms;
  int is_dir;
} ren_ent;

typedef struct {
  char *path;
  uint64_t hash;
} canary_ent;

typedef struct {
  uint32_t key;
  uint32_t val;
  uint8_t used;
} ct_ent;

typedef struct {
  uint32_t key;
  uint8_t used;
} set_ent;

typedef struct {
  int have_stat;
  uint32_t size;
  uint64_t actual_size;
  int sampled;
  uint16_t ent_head;
  uint16_t ent_max;
  uint16_t flags;
  uint16_t aux;
} sample_out;

static FILE *g_out;
static char *g_out_path;
static int g_ifd = -1;
static uint16_t g_seq;
static volatile sig_atomic_t g_stop;

static watch_ent *g_watches;
static size_t g_nwatches;
static size_t g_capwatches;
static pend_ent *g_pends;
static size_t g_npends;
static size_t g_cappends;
static ren_ent *g_rens;
static size_t g_nrens;
static size_t g_caprens;
static canary_ent *g_canaries;
static size_t g_ncanaries;
static size_t g_capcanaries;
static char **g_assume_roots;
static size_t g_nassume;

static ct_ent g_ct[CT_SIZE];
static size_t g_ct_count;
static ct_ent g_sc[SC_SIZE];
static set_ent g_assume[AS_SIZE];

static uint32_t g_start_wall;
static uint32_t g_rate_sec;
static uint32_t g_rate_count;
static uint64_t g_rate_bytes;

static void fatal(const char *msg) {
  fprintf(stderr, "rgrec: %s\n", msg);
  exit(2);
}

static void *xmalloc(size_t n) {
  void *p = malloc(n == 0u ? 1u : n);
  if (p == NULL) fatal("out of memory");
  return p;
}

static char *xstrdup(const char *s) {
  size_t n = strlen(s) + 1u;
  char *p = (char *)xmalloc(n);
  memcpy(p, s, n);
  return p;
}

static char *path_join(const char *a, const char *b) {
  size_t na = strlen(a);
  size_t nb = strlen(b);
  int slash = na > 0u && a[na - 1u] != '/';
  char *p = (char *)xmalloc(na + nb + (slash ? 2u : 1u));
  memcpy(p, a, na);
  if (slash) p[na++] = '/';
  memcpy(p + na, b, nb + 1u);
  return p;
}

static uint64_t mono_ms64(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint32_t mono_ms(void) { return (uint32_t)mono_ms64(); }

static uint32_t hash_key(uint32_t x, unsigned int bits) {
  return (x * 2654435761u) >> (32u - bits);
}

static uint32_t path_key(const char *path) {
  return rg_hash_path(path, strlen(path));
}

static int hash_file(const char *path, uint64_t *out) {
  int fd = open(path, O_RDONLY);
  uint8_t buf[8192];
  uint64_t h = 14695981039346656037ULL;
  ssize_t n;

  if (fd < 0) return -1;
  while ((n = read(fd, buf, sizeof(buf))) > 0) {
    ssize_t i;
    for (i = 0; i < n; i++) {
      h ^= (uint64_t)buf[i];
      h *= 1099511628211ULL;
    }
  }
  close(fd);
  if (n < 0) return -1;
  *out = h;
  return 0;
}

static int path_under(const char *root, const char *path) {
  size_t n = strlen(root);
  if (strncmp(root, path, n) != 0) return 0;
  if (path[n] == '\0') return 1;
  if (n == 1u && root[0] == '/') return 1;
  return path[n] == '/';
}

static int assume_has(const char *path) {
  size_t i;
  for (i = 0; i < g_nassume; i++) {
    if (path_under(g_assume_roots[i], path)) return 1;
  }
  return 0;
}

/* ---- 만든 시각 표: 이름 해시 -> 시각(초) ---- */

static int ct_lookup(uint32_t key, uint32_t *val) {
  uint32_t i = hash_key(key, CT_BITS);
  uint32_t n;
  for (n = 0; n < CT_SIZE; n++) {
    ct_ent *e = &g_ct[(i + n) & (CT_SIZE - 1u)];
    if (e->used == 0u) return 0;
    if (e->used == 1u && e->key == key) {
      *val = e->val;
      return 1;
    }
  }
  return 0;
}

static void ct_insert(uint32_t key, uint32_t val, int overwrite) {
  uint32_t i = hash_key(key, CT_BITS);
  uint32_t n;
  if (g_ct_count >= CT_MAX && !overwrite) return;
  for (n = 0; n < CT_SIZE; n++) {
    ct_ent *e = &g_ct[(i + n) & (CT_SIZE - 1u)];
    if (e->used == 1u && e->key == key) {
      if (overwrite) e->val = val;
      return;
    }
    if (e->used != 1u) {
      if (g_ct_count >= CT_MAX) return;
      e->key = key;
      e->val = val;
      e->used = 1u;
      g_ct_count++;
      return;
    }
  }
}

static void ct_remove(uint32_t key) {
  uint32_t i = hash_key(key, CT_BITS);
  uint32_t n;
  for (n = 0; n < CT_SIZE; n++) {
    ct_ent *e = &g_ct[(i + n) & (CT_SIZE - 1u)];
    if (e->used == 0u) return;
    if (e->used == 1u && e->key == key) {
      e->used = 2u;
      g_ct_count--;
      return;
    }
  }
}

/* ---- 표본 2초 제한 ---- */

static int sc_recent(uint32_t key, uint32_t now) {
  uint32_t i = hash_key(key, SC_BITS);
  uint32_t n;
  for (n = 0; n < SC_SIZE; n++) {
    ct_ent *e = &g_sc[(i + n) & (SC_SIZE - 1u)];
    if (e->used == 0u) return 0;
    if (e->key == key) return (uint32_t)(now - e->val) < SAMPLE_GAP_MS;
  }
  return 0;
}

static void sc_mark(uint32_t key, uint32_t now) {
  uint32_t i = hash_key(key, SC_BITS);
  uint32_t n;
  for (n = 0; n < SC_SIZE; n++) {
    ct_ent *e = &g_sc[(i + n) & (SC_SIZE - 1u)];
    if (e->used == 0u || e->key == key) {
      e->key = key;
      e->val = now;
      e->used = 1u;
      return;
    }
  }
}

/* ---- --assume-old 로 본 파일 집합 ---- */

static void assume_add(uint32_t key) {
  uint32_t i = hash_key(key, AS_BITS);
  uint32_t n;
  for (n = 0; n < AS_SIZE; n++) {
    set_ent *e = &g_assume[(i + n) & (AS_SIZE - 1u)];
    if (e->used == 1u && e->key == key) return;
    if (e->used != 1u) {
      e->key = key;
      e->used = 1u;
      return;
    }
  }
}

static int assume_seen(uint32_t key) {
  uint32_t i = hash_key(key, AS_BITS);
  uint32_t n;
  for (n = 0; n < AS_SIZE; n++) {
    set_ent *e = &g_assume[(i + n) & (AS_SIZE - 1u)];
    if (e->used == 0u) return 0;
    if (e->used == 1u && e->key == key) return 1;
  }
  return 0;
}

static void assume_remove(uint32_t key) {
  uint32_t i = hash_key(key, AS_BITS);
  uint32_t n;
  for (n = 0; n < AS_SIZE; n++) {
    set_ent *e = &g_assume[(i + n) & (AS_SIZE - 1u)];
    if (e->used == 0u) return;
    if (e->key == key) {
      e->used = 2u;
      return;
    }
  }
}

/* ---- 감시 목록 ---- */

static size_t watch_find(int wd) {
  size_t i;
  for (i = 0; i < g_nwatches; i++) {
    if (g_watches[i].wd == wd) return i;
  }
  return (size_t)-1;
}

static void watch_set(int wd, const char *path) {
  size_t i = watch_find(wd);
  if (i != (size_t)-1) {
    free(g_watches[i].path);
    g_watches[i].path = xstrdup(path);
    return;
  }
  if (g_nwatches == g_capwatches) {
    size_t cap = g_capwatches == 0u ? 32u : g_capwatches * 2u;
    watch_ent *p = (watch_ent *)realloc(g_watches, cap * sizeof(*p));
    if (p == NULL) fatal("out of memory");
    g_watches = p;
    g_capwatches = cap;
  }
  g_watches[g_nwatches].wd = wd;
  g_watches[g_nwatches].path = xstrdup(path);
  g_nwatches++;
}

static void watch_remove(int wd) {
  size_t i = watch_find(wd);
  if (i == (size_t)-1) return;
  free(g_watches[i].path);
  g_watches[i] = g_watches[g_nwatches - 1u];
  g_nwatches--;
}

static const uint32_t g_watch_mask = IN_CREATE | IN_MODIFY | IN_DELETE |
                                     IN_MOVED_FROM | IN_MOVED_TO;

static int watch_add(const char *path) {
  int wd = inotify_add_watch(g_ifd, path, g_watch_mask);
  if (wd < 0) return -1;
  watch_set(wd, path);
  return 0;
}

static void drop_watches_under(const char *path) {
  size_t i = 0;
  while (i < g_nwatches) {
    if (path_under(path, g_watches[i].path)) {
      int wd = g_watches[i].wd;
      inotify_rm_watch(g_ifd, wd);
      watch_remove(wd);
    } else {
      i++;
    }
  }
}

static void rename_watch_prefix(const char *oldp, const char *newp) {
  size_t i;
  size_t nold = strlen(oldp);
  for (i = 0; i < g_nwatches; i++) {
    if (path_under(oldp, g_watches[i].path)) {
      const char *suffix = g_watches[i].path + nold;
      size_t nn = strlen(newp);
      size_t ns = strlen(suffix);
      char *p = (char *)xmalloc(nn + ns + 1u);
      memcpy(p, newp, nn);
      memcpy(p + nn, suffix, ns + 1u);
      free(g_watches[i].path);
      g_watches[i].path = p;
    }
  }
}

/* ---- 대기 사건 ---- */

static size_t pend_find(const char *path) {
  size_t i;
  for (i = 0; i < g_npends; i++) {
    if (strcmp(g_pends[i].path, path) == 0) return i;
  }
  return (size_t)-1;
}

static void pend_remove_at(size_t i) {
  free(g_pends[i].path);
  g_pends[i] = g_pends[g_npends - 1u];
  g_npends--;
}

static void pend_add(const char *path, int kind, uint32_t now) {
  size_t i = pend_find(path);
  if (i != (size_t)-1) {
    g_pends[i].last_ms = now;
    if (kind == RG_EV_CREATE) g_pends[i].kind = RG_EV_CREATE;
    return;
  }
  if (g_npends == g_cappends) {
    size_t cap = g_cappends == 0u ? 64u : g_cappends * 2u;
    pend_ent *p = (pend_ent *)realloc(g_pends, cap * sizeof(*p));
    if (p == NULL) fatal("out of memory");
    g_pends = p;
    g_cappends = cap;
  }
  g_pends[g_npends].path = xstrdup(path);
  g_pends[g_npends].kind = kind;
  g_pends[g_npends].first_ms = now;
  g_pends[g_npends].last_ms = now;
  g_npends++;
}

/* ---- 이름 변경 짝 ---- */

static size_t ren_find(int cookie) {
  size_t i;
  for (i = 0; i < g_nrens; i++) {
    if (g_rens[i].cookie == cookie) return i;
  }
  return (size_t)-1;
}

static void ren_remove_at(size_t i) {
  free(g_rens[i].path);
  g_rens[i] = g_rens[g_nrens - 1u];
  g_nrens--;
}

static void ren_add(int cookie, const char *path, uint32_t now, int is_dir) {
  size_t i = ren_find(cookie);
  if (i != (size_t)-1) ren_remove_at(i);
  if (g_nrens == g_caprens) {
    size_t cap = g_caprens == 0u ? 16u : g_caprens * 2u;
    ren_ent *p = (ren_ent *)realloc(g_rens, cap * sizeof(*p));
    if (p == NULL) fatal("out of memory");
    g_rens = p;
    g_caprens = cap;
  }
  g_rens[g_nrens].cookie = cookie;
  g_rens[g_nrens].path = xstrdup(path);
  g_rens[g_nrens].ms = now;
  g_rens[g_nrens].is_dir = is_dir;
  g_nrens++;
}

/* ---- 미끼 ---- */

static int canary_find(const char *path) {
  size_t i;
  for (i = 0; i < g_ncanaries; i++) {
    if (strcmp(g_canaries[i].path, path) == 0) return (int)i;
  }
  return -1;
}

static void canary_add(const char *path) {
  uint64_t h;
  canary_ent *p;
  if (hash_file(path, &h) != 0) fatal("cannot read canary");
  if (g_ncanaries == g_capcanaries) {
    size_t cap = g_capcanaries == 0u ? 8u : g_capcanaries * 2u;
    p = (canary_ent *)realloc(g_canaries, cap * sizeof(*p));
    if (p == NULL) fatal("out of memory");
    g_canaries = p;
    g_capcanaries = cap;
  }
  g_canaries[g_ncanaries].path = xstrdup(path);
  g_canaries[g_ncanaries].hash = h;
  g_ncanaries++;
}

/* ---- 표본 ---- */

static int pread_full(int fd, uint8_t *buf, size_t len, uint64_t off) {
  size_t done = 0;
  while (done < len) {
    ssize_t n = pread(fd, buf + done, len - done, (off_t)(off + (uint64_t)done));
    if (n <= 0) return -1;
    done += (size_t)n;
  }
  return 0;
}

static int open_retry(const char *path) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 250000000L;
    nanosleep(&ts, NULL);
    fd = open(path, O_RDONLY);
  }
  return fd;
}

static int tail_has_eocd(const uint8_t *p, size_t n) {
  size_t i;
  if (n < 4u) return 0;
  for (i = 0; i + 4u <= n; i++) {
    if (p[i] == 0x50u && p[i + 1u] == 0x4Bu && p[i + 2u] == 0x05u &&
        p[i + 3u] == 0x06u) {
      return 1;
    }
  }
  return 0;
}

static int is_zip_ext_id(uint16_t id) { return id >= 1u && id <= 6u; }

static int is_note_ext(const rg_pathinfo *pi) {
  if (pi->ext_id == 0u && pi->ext_hash == 0u) return 1;
  return pi->ext_id == 20u || pi->ext_id == 22u || pi->ext_id == 24u ||
         pi->ext_id == 25u;
}

static int file_btime(const char *path, uint64_t *out);
static void walk_dir(const char *dir, int depth, int emit_new);

/* 0: stat 성공(표본은 선택), -1: stat 실패. */
static int sample_file(const char *path, int kind, uint32_t now, sample_out *out) {
  struct stat st;
  rg_pathinfo pi;
  uint64_t off[8];
  uint32_t len[8];
  uint32_t total = 0;
  uint32_t sec;
  int nseg, i, fd;
  uint8_t *buf = NULL;
  uint8_t *head;
  size_t head_len;
  int dbl;
  char *checkpath = NULL;
  int mm;

  memset(out, 0, sizeof(*out));
  out->ent_head = RG_ENT_NONE;
  out->ent_max = RG_ENT_NONE;
  if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
  out->have_stat = 1;
  out->actual_size = (uint64_t)st.st_size;
  out->size = st.st_size < 0 || (uint64_t)st.st_size > 0xFFFFFFFFULL
                  ? 0xFFFFFFFFu
                  : (uint32_t)st.st_size;
  if (kind == RG_EV_DELETE || st.st_size == 0) return 0;

  if (sc_recent(path_key(path), now)) return 0;
  nseg = rg_sample_plan((uint64_t)st.st_size, off, len);
  if (nseg <= 0) return 0;
  for (i = 0; i < nseg; i++) total += len[i];

  sec = now / 1000u;
  if (sec != g_rate_sec) {
    g_rate_sec = sec;
    g_rate_count = 0;
    g_rate_bytes = 0;
  }
  if (g_rate_count >= SAMPLE_PER_SEC ||
      g_rate_bytes + (uint64_t)total > (uint64_t)SAMPLE_BYTES_PER_SEC) {
    return 0;
  }
  if (kind != RG_EV_RENAME) sc_mark(path_key(path), now); /* C6: 이름부터 바꾸고 곧바로 내용을 바꾸는 파일을 놓치지 않는다 */
  g_rate_count++;
  g_rate_bytes += total;

  fd = open_retry(path);
  if (fd < 0) return 0;
  buf = (uint8_t *)xmalloc(total);
  {
    uint32_t done = 0;
    for (i = 0; i < nseg; i++) {
      if (pread_full(fd, buf + done, len[i], off[i]) != 0) {
        free(buf);
        close(fd);
        return 0;
      }
      done += len[i];
    }
  }
  close(fd);

  out->sampled = 1;
  out->flags |= RG_F_SAMPLED;
  {
    uint32_t done = 0;
    for (i = 0; i < nseg; i++) {
      uint32_t q = rg_entropy_q16(buf + done, len[i]);
      uint16_t q8 = (uint16_t)(q >> 8);
      if (i == 0) out->ent_head = q8;
      if (q8 > out->ent_max || i == 0) out->ent_max = q8;
      done += len[i];
    }
  }

  head = buf;
  head_len = len[0] < 1024u ? len[0] : 1024u;
  dbl = rg_double_ext(path);
  if (dbl) {
    size_t n = strlen(path);
    size_t base = n;
    while (base > 0u && path[base - 1u] != '/' && path[base - 1u] != '\\') base--;
    {
      size_t dot = n;
      size_t k;
      for (k = n; k > base; k--) {
        if (path[k - 1u] == '.') {
          dot = k - 1u;
          break;
        }
      }
      checkpath = (char *)xmalloc(dot + 1u);
      memcpy(checkpath, path, dot);
      checkpath[dot] = '\0';
    }
  } else {
    checkpath = xstrdup(path);
  }

  mm = rg_ext_mismatch(checkpath, head, head_len);
  if (mm == 1) out->flags |= RG_F_MAGIC_BAD;
  else if (mm == 0) out->flags |= RG_F_MAGIC_OK;

  rg_path_info(checkpath, &pi);
  if (mm == 0 && is_zip_ext_id(pi.ext_id)) {
    uint32_t tail_len = out->actual_size < TAIL_SCAN_MAX
                             ? (uint32_t)out->actual_size
                             : TAIL_SCAN_MAX;
    uint8_t *tail = (uint8_t *)xmalloc(tail_len == 0u ? 1u : tail_len);
    int tfd = open(path, O_RDONLY);
    if (tfd >= 0) {
      if (pread_full(tfd, tail, tail_len, out->actual_size - tail_len) == 0) {
        g_rate_bytes += tail_len;
        if (!tail_has_eocd(tail, tail_len)) out->flags |= RG_F_TAIL_BAD;
      }
      close(tfd);
    }
    free(tail);
  }

  rg_path_info(path, &pi);
  if (out->size <= 16384u && is_note_ext(&pi)) {
    int score = rg_note_score(path, buf, out->size);
    out->flags |= RG_F_SMALLTEXT;
    if (kind == RG_EV_CREATE || kind == RG_EV_MODIFY) out->aux = (uint16_t)score;
  }
  free(checkpath);
  free(buf);
  return 0;
}

/* ---- 사건 출력 ---- */

static void write_event(const rg_event *e) {
  uint8_t b[48];
  rg_event_put(b, e);
  if (fwrite(b, 1, sizeof(b), g_out) != sizeof(b)) fatal("write failed");
  if (fflush(g_out) != 0) fatal("write failed");
}

static void emit_overflow(uint32_t now) {
  rg_event e;
  memset(&e, 0, sizeof(e));
  e.t_ms = now;
  e.kind = RG_EV_OVERFLOW;
  e.src = RG_SRC_SIM;
  e.seq = g_seq++;
  e.ent_head = RG_ENT_NONE;
  e.ent_max = RG_ENT_NONE;
  write_event(&e);
}

static void emit_event(const char *path, int kind, const char *old_path,
                       uint32_t now) {
  rg_event e;
  sample_out so;
  int dbl;
  int ci;
  int have_stat;
  uint32_t now_wall = (uint32_t)time(NULL);
  uint32_t ct = 0;
  int have_ct = 0;
  int pre = 0;

  if (g_out_path != NULL && strcmp(path, g_out_path) == 0) return;

  memset(&e, 0, sizeof(e));
  e.t_ms = now;
  e.kind = (uint8_t)kind;
  e.src = RG_SRC_SIM;
  e.seq = g_seq++;
  e.ent_head = RG_ENT_NONE;
  e.ent_max = RG_ENT_NONE;
  dbl = rg_double_ext(path);
  rg_event_set_path(&e, path, old_path, dbl);

  ci = canary_find(old_path != NULL ? old_path : path);
  if (ci < 0) ci = canary_find(path);
  if (ci >= 0) {
    e.flags = (uint16_t)(e.flags | RG_F_CANARY);
    if (kind != RG_EV_DELETE) {
      uint64_t h;
      if (hash_file(path, &h) == 0 && h != g_canaries[ci].hash) {
        e.flags = (uint16_t)(e.flags | RG_F_CANARY_BAD);
      }
    }
  }

  have_stat = sample_file(path, kind, now, &so) == 0 && so.have_stat;
  if (kind == RG_EV_DELETE) {
    e.size = 0;
  } else if (have_stat) {
    e.size = so.size;
    e.flags = (uint16_t)(e.flags | so.flags);
    e.ent_head = so.ent_head;
    e.ent_max = so.ent_max;
    if (kind == RG_EV_CREATE || kind == RG_EV_MODIFY) e.aux = so.aux;
  }

  if (kind == RG_EV_DELETE) {
    if (assume_seen(path_key(path))) {
      pre = 1;
      assume_remove(path_key(path));
    } else if (ct_lookup(e.name_hash, &ct)) {
      if (now_wall >= ct && now_wall - ct >= 600u) pre = 1;
      ct_remove(e.name_hash);
    }
  } else if (have_stat) {
    uint64_t bt;
    if (file_btime(path, &bt) == 0 && bt <= 0xFFFFFFFFULL) {
      ct = (uint32_t)bt;
      have_ct = 1;
    } else if (kind == RG_EV_CREATE) {
      ct = now_wall;
      have_ct = 1;
    } else if (kind == RG_EV_RENAME && old_path != NULL) {
      rg_pathinfo oldpi;
      rg_path_info(old_path, &oldpi);
      if (ct_lookup(oldpi.name_hash, &ct)) have_ct = 1;
      else if (ct_lookup(e.name_hash, &ct)) have_ct = 1;
      else {
        ct = now_wall;
        have_ct = 1;
      }
    } else if (ct_lookup(e.name_hash, &ct)) {
      have_ct = 1;
    } else {
      ct = now_wall;
      have_ct = 1;
    }
    if (kind == RG_EV_CREATE || kind == RG_EV_RENAME) {
      ct_insert(e.name_hash, have_ct ? ct : now_wall, 1);
    } else {
      ct_insert(e.name_hash, have_ct ? ct : now_wall, 0);
    }
    if (assume_seen(path_key(path))) {
      pre = 1;
    } else if (have_ct && now_wall >= ct && now_wall - ct >= 600u) {
      pre = 1;
    }
  }

  if (kind == RG_EV_RENAME && old_path != NULL) {
    rg_pathinfo oldpi;
    rg_path_info(old_path, &oldpi);
    if (oldpi.name_hash != e.name_hash) ct_remove(oldpi.name_hash);
  }
  if (pre) e.flags = (uint16_t)(e.flags | RG_F_PREEXIST);
  write_event(&e);
}

static void flush_pending(uint32_t now, int force) {
  size_t i = 0;
  while (i < g_npends) {
    pend_ent *p = &g_pends[i];
    if (force || (uint32_t)(now - p->last_ms) >= COALESCE_QUIET_MS ||
        (uint32_t)(now - p->first_ms) >= COALESCE_MAX_MS) {
      emit_event(p->path, p->kind, NULL, now);
      pend_remove_at(i);
    } else {
      i++;
    }
  }
}

static void expire_renames(uint32_t now, int force) {
  size_t i = 0;
  while (i < g_nrens) {
    ren_ent *r = &g_rens[i];
    if (force || (uint32_t)(now - r->ms) >= RENAME_WAIT_MS) {
      if (r->is_dir) {
        drop_watches_under(r->path);
      } else {
        size_t pi = pend_find(r->path);
        if (pi != (size_t)-1) {
          int kind = g_pends[pi].kind;
          pend_remove_at(pi);
          emit_event(r->path, kind, NULL, now);
        }
        emit_event(r->path, RG_EV_DELETE, NULL, now);
      }
      ren_remove_at(i);
    } else {
      i++;
    }
  }
}

static void on_moved_from(const char *path, int cookie, int is_dir, uint32_t now) {
  ren_add(cookie, path, now, is_dir);
}

static void on_moved_to(const char *path, int cookie, int is_dir, uint32_t now) {
  size_t i = ren_find(cookie);
  if (i == (size_t)-1) {
    if (is_dir) {
      if (watch_add(path) == 0) walk_dir(path, 1, 1);
    } else {
      pend_add(path, RG_EV_CREATE, now);
    }
    return;
  }
  if (is_dir && g_rens[i].is_dir) {
    rename_watch_prefix(g_rens[i].path, path);
  } else if (!is_dir && !g_rens[i].is_dir) {
    size_t pi;
    if (assume_seen(path_key(g_rens[i].path))) {
      assume_remove(path_key(g_rens[i].path));
      assume_add(path_key(path));
    }
    pi = pend_find(g_rens[i].path);
    if (pi != (size_t)-1) {
      int kind = g_pends[pi].kind;
      pend_remove_at(pi);
      emit_event(path, kind, g_rens[i].path, now);
    }
    emit_event(path, RG_EV_RENAME, g_rens[i].path, now);
  }
  ren_remove_at(i);
}

/* ---- 시작 훑기 ---- */

static int file_btime(const char *path, uint64_t *out) {
  struct statx st;
  if (statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_BTIME, &st) != 0) return -1;
  if ((st.stx_mask & STATX_BTIME) == 0u || st.stx_btime.tv_sec <= 0) return -1;
  *out = (uint64_t)st.stx_btime.tv_sec;
  return 0;
}

static void snapshot_file(const char *path) {
  rg_pathinfo pi;
  uint64_t bt;
  uint32_t ct;

  rg_path_info(path, &pi);
  if (file_btime(path, &bt) == 0 && bt <= 0xFFFFFFFFULL) {
    ct = (uint32_t)bt;
  } else {
    ct = g_start_wall;
  }
  ct_insert(pi.name_hash, ct, 0);
  if (assume_has(path)) assume_add(path_key(path));
}

static void note_new_file(const char *path, uint32_t now) {
  rg_pathinfo pi;
  uint64_t bt;
  uint32_t ct;

  rg_path_info(path, &pi);
  if (file_btime(path, &bt) == 0 && bt <= 0xFFFFFFFFULL) {
    ct = (uint32_t)bt;
  } else {
    ct = (uint32_t)time(NULL);
  }
  ct_insert(pi.name_hash, ct, 1);
  pend_add(path, RG_EV_CREATE, now);
}

static void walk_dir(const char *dir, int depth, int emit_new) {
  DIR *d;
  struct dirent *de;

  if (depth > 128) return;
  d = opendir(dir);
  if (d == NULL) return;
  while ((de = readdir(d)) != NULL) {
    char *path;
    struct stat st;
    if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
    path = path_join(dir, de->d_name);
    if (lstat(path, &st) == 0) {
      if (S_ISDIR(st.st_mode)) {
        if (watch_add(path) == 0) walk_dir(path, depth + 1, emit_new);
      } else if (S_ISREG(st.st_mode)) {
        if (emit_new) {
          note_new_file(path, mono_ms());
        } else {
          snapshot_file(path);
        }
      }
    }
    free(path);
  }
  closedir(d);
}

static void handle_inotify(struct inotify_event *ev, uint32_t now) {
  size_t wi;
  char *path;
  int is_dir;

  if ((ev->mask & IN_Q_OVERFLOW) != 0u) {
    emit_overflow(now);
    return;
  }
  if ((ev->mask & IN_IGNORED) != 0u) {
    watch_remove(ev->wd);
    return;
  }
  wi = watch_find(ev->wd);
  if (wi == (size_t)-1 || ev->len == 0u) return;
  path = path_join(g_watches[wi].path, ev->name);
  is_dir = (ev->mask & IN_ISDIR) != 0u;

  if ((ev->mask & IN_CREATE) != 0u) {
    if (is_dir) {
      if (watch_add(path) == 0) walk_dir(path, 1, 1);
    } else {
      pend_add(path, RG_EV_CREATE, now);
    }
  } else if ((ev->mask & IN_MODIFY) != 0u) {
    if (!is_dir) pend_add(path, RG_EV_MODIFY, now);
  } else if ((ev->mask & IN_DELETE) != 0u) {
    if (!is_dir) {
      size_t pi = pend_find(path);
      if (pi != (size_t)-1) {
        int kind = g_pends[pi].kind;
        pend_remove_at(pi);
        emit_event(path, kind, NULL, now);
      }
      emit_event(path, RG_EV_DELETE, NULL, now);
    }
  } else if ((ev->mask & IN_MOVED_FROM) != 0u) {
    on_moved_from(path, (int)ev->cookie, is_dir, now);
  } else if ((ev->mask & IN_MOVED_TO) != 0u) {
    on_moved_to(path, (int)ev->cookie, is_dir, now);
  }
  free(path);
}

static void on_signal(int sig) {
  (void)sig;
  g_stop = 1;
}

static void usage(void) {
  fprintf(stderr,
          "usage: rgrec <out.rgl> <seconds|0> <folder>... "
          "[--canary <path>]... [--assume-old <folder>]...\n");
}

static int parse_seconds(const char *s, uint32_t *out) {
  char *end;
  unsigned long v = strtoul(s, &end, 10);
  if (end == s || *end != '\0' || v > 0xFFFFFFFFul) return -1;
  *out = (uint32_t)v;
  return 0;
}

int main(int argc, char **argv) {
  const char *out_arg = NULL;
  const char *sec_arg = NULL;
  const char **roots = NULL;
  const char **canary_args = NULL;
  const char **assume_args = NULL;
  size_t nroots = 0, ncanary_args = 0, nassume_args = 0;
  size_t caproots = 0, capcanary = 0, capassume = 0;
  uint32_t seconds = 0;
  uint64_t end_at = 0;
  uint8_t header[16] = {'R', 'G', 'L', '1', 1, 0, 48, 0, 0, 0, 0, 0, 0, 0, 0, 0};
  struct sigaction sa;
  size_t i;
  int rc = 0;

  for (i = 1; i < (size_t)argc; i++) {
    if (strcmp(argv[i], "--canary") == 0 && i + 1u < (size_t)argc) {
      if (ncanary_args == capcanary) {
        size_t cap = capcanary == 0u ? 8u : capcanary * 2u;
        const char **p = (const char **)realloc(canary_args, cap * sizeof(*p));
        if (p == NULL) fatal("out of memory");
        canary_args = p;
        capcanary = cap;
      }
      canary_args[ncanary_args++] = argv[++i];
    } else if (strcmp(argv[i], "--assume-old") == 0 && i + 1u < (size_t)argc) {
      if (nassume_args == capassume) {
        size_t cap = capassume == 0u ? 8u : capassume * 2u;
        const char **p = (const char **)realloc(assume_args, cap * sizeof(*p));
        if (p == NULL) fatal("out of memory");
        assume_args = p;
        capassume = cap;
      }
      assume_args[nassume_args++] = argv[++i];
    } else if (argv[i][0] == '-' && argv[i][1] == '-') {
      usage();
      return 2;
    } else if (out_arg == NULL) {
      out_arg = argv[i];
    } else if (sec_arg == NULL) {
      sec_arg = argv[i];
    } else {
      if (nroots == caproots) {
        size_t cap = caproots == 0u ? 8u : caproots * 2u;
        const char **p = (const char **)realloc(roots, cap * sizeof(*p));
        if (p == NULL) fatal("out of memory");
        roots = p;
        caproots = cap;
      }
      roots[nroots++] = argv[i];
    }
  }
  if (out_arg == NULL || sec_arg == NULL || nroots == 0u ||
      parse_seconds(sec_arg, &seconds) != 0) {
    usage();
    return 2;
  }

  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = on_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);

  g_out = fopen(out_arg, "wb");
  if (g_out == NULL) fatal("cannot open output");
  if (fwrite(header, 1, sizeof(header), g_out) != sizeof(header)) fatal("write failed");
  if (fflush(g_out) != 0) fatal("write failed");
  g_out_path = realpath(out_arg, NULL);

  g_ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
  if (g_ifd < 0) fatal("inotify_init1 failed");
  g_start_wall = (uint32_t)time(NULL);

  for (i = 0; i < nassume_args; i++) {
    char *p = realpath(assume_args[i], NULL);
    char **tmp;
    if (p == NULL) fatal("bad --assume-old folder");
    tmp = (char **)realloc(g_assume_roots, (g_nassume + 1u) * sizeof(*tmp));
    if (tmp == NULL) fatal("out of memory");
    g_assume_roots = tmp;
    g_assume_roots[g_nassume++] = p;
  }
  for (i = 0; i < ncanary_args; i++) {
    char *p = realpath(canary_args[i], NULL);
    if (p == NULL) fatal("bad --canary path");
    canary_add(p);
    free(p);
  }
  for (i = 0; i < nroots; i++) {
    char *p = realpath(roots[i], NULL);
    struct stat st;
    if (p == NULL || stat(p, &st) != 0 || !S_ISDIR(st.st_mode)) {
      free(p);
      fatal("bad watch folder");
    }
    if (watch_add(p) != 0) {
      free(p);
      fatal("cannot watch folder");
    }
    walk_dir(p, 1, 0);
    free(p);
  }

  if (seconds > 0u) end_at = mono_ms64() + (uint64_t)seconds * 1000u;
  while (!g_stop) {
    uint64_t now64 = mono_ms64();
    uint32_t now;
    int timeout = 20;
    struct pollfd pfd;
    int pr;

    if (seconds > 0u) {
      if (now64 >= end_at) break;
      if (end_at - now64 < 20u) timeout = (int)(end_at - now64);
    }
    now = (uint32_t)now64;
    flush_pending(now, 0);
    expire_renames(now, 0);

    pfd.fd = g_ifd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    pr = poll(&pfd, 1, timeout);
    if (pr < 0) {
      if (errno == EINTR) continue;
      fatal("poll failed");
    }
    if (pr > 0 && (pfd.revents & POLLIN) != 0) {
      union {
        struct inotify_event align;
        uint8_t buf[16384];
      } inbuf;
      ssize_t n = read(g_ifd, inbuf.buf, sizeof(inbuf.buf));
      if (n > 0) {
        uint8_t *p = inbuf.buf;
        uint8_t *end = inbuf.buf + n;
        while (p + sizeof(struct inotify_event) <= end) {
          struct inotify_event *ev = (struct inotify_event *)p;
          if (p + sizeof(*ev) + ev->len > end) break;
          handle_inotify(ev, mono_ms());
          p += sizeof(*ev) + ev->len;
        }
      } else if (n < 0 && errno != EAGAIN && errno != EINTR) {
        fatal("inotify read failed");
      }
    }
  }

  {
    uint32_t now = mono_ms();
    flush_pending(now, 1);
    expire_renames(now, 1);
    flush_pending(now, 1);
  }
  fclose(g_out);
  close(g_ifd);

  free(g_out_path);
  for (i = 0; i < g_nwatches; i++) free(g_watches[i].path);
  for (i = 0; i < g_npends; i++) free(g_pends[i].path);
  for (i = 0; i < g_nrens; i++) free(g_rens[i].path);
  for (i = 0; i < g_ncanaries; i++) free(g_canaries[i].path);
  for (i = 0; i < g_nassume; i++) free(g_assume_roots[i]);
  free(g_watches);
  free(g_pends);
  free(g_rens);
  free(g_canaries);
  free(g_assume_roots);
  free(roots);
  free(canary_args);
  free(assume_args);
  return rc;
}
