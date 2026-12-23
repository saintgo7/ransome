#include "agent.h"
#include "rg_entropy.h"
#include "rg_magic.h"
#include "rg_note.h"

#define RG_TAIL_BYTES (66u * 1024u)

static wchar_t smp_plain[RG_FULL_MAXW] RG_BSS;
static wchar_t smp_nt[RG_FULL_MAXW] RG_BSS;
static char smp_fake[1024] RG_BSS;
static uint8_t smp_buf[65536] RG_BSS;
static uint8_t smp_tail[RG_TAIL_BYTES] RG_BSS;
static uint8_t smp_head[1024] RG_BSS;

void sampler_init(rg_host *h) {
  h->recent_n = 0;
  h->sample_sec = 0;
  h->sample_n = 0;
  h->sample_bytes = 0;
}

static int path_same(const char *a, const char *b) {
  while (*a && *b) {
    int ca = (uint8_t)*a, cb = (uint8_t)*b;
    if (ca == '/') ca = '\\';
    if (cb == '/') cb = '\\';
    if (ca >= 'A' && ca <= 'Z') ca += 'a' - 'A';
    if (cb >= 'A' && cb <= 'Z') cb += 'a' - 'A';
    if (ca != cb) return 0;
    a++; b++;
  }
  return *a == 0 && *b == 0;
}

static uint32_t sat64(uint64_t v) { return v > 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)v; }

static int get_attrs(const char *path_u8, WIN32_FILE_ATTRIBUTE_DATA *fad) {
  rg_w_from_utf8(path_u8, smp_plain, RG_FULL_MAXW);
  rg_nt_path(smp_nt, RG_FULL_MAXW, smp_plain);
  return GetFileAttributesExW(smp_nt, GetFileExInfoStandard, fad) != 0;
}

static void set_common(rg_host *h, rg_event *e, int root, const char *path_u8) {
  if (root < 0 || root >= h->nroots) return;
  rg_w_from_utf8(path_u8, smp_plain, RG_FULL_MAXW);
  if (h->roots[root].removable) e->flags |= RG_F_REMOVABLE;
  if (cfg_path_excluded(h, root, smp_plain)) e->flags |= RG_F_EXCLUDED;
}

static int recent_hit(rg_host *h, const rg_event *e, uint32_t now) {
  int i, n = h->recent_n < RG_RECENT_MAX ? h->recent_n : RG_RECENT_MAX;
  for (i = 0; i < n; i++) {
    if (h->recent[i].a == e->dir_hash && h->recent[i].b == e->name_hash &&
        now - h->recent[i].ms < 2000u) return 1;
  }
  return 0;
}

static void recent_add(rg_host *h, const rg_event *e, uint32_t now) {
  int i, n = h->recent_n < RG_RECENT_MAX ? h->recent_n : RG_RECENT_MAX;
  for (i = 0; i < n; i++) {
    if (h->recent[i].a == e->dir_hash && h->recent[i].b == e->name_hash) {
      h->recent[i].ms = now;
      return;
    }
  }
  i = h->recent_n & (RG_RECENT_MAX - 1);
  h->recent[i].a = e->dir_hash;
  h->recent[i].b = e->name_hash;
  h->recent[i].ms = now;
  if (h->recent_n < RG_RECENT_MAX) h->recent_n++;
}

static int known_magic_hit(rg_host *h, const uint8_t *head, uint32_t n) {
  int i;
  for (i = 0; i < h->cfg.nknown_magic && i < 16; i++) {
    int len = h->cfg.known_magic_len[i];
    if (len > 0 && (uint32_t)len <= n && memcmp(head, h->cfg.known_magic[i], (size_t)len) == 0) return 1;
  }
  return 0;
}

static int zip_ext(uint16_t id) { return id >= 1 && id <= 6; }

static int has_eocd(const uint8_t *p, size_t n) {
  size_t i;
  if (n < 4) return 0;
  for (i = 0; i + 4 <= n; i++) {
    if (p[i] == 0x50 && p[i + 1] == 0x4B && p[i + 2] == 0x05 && p[i + 3] == 0x06) return 1;
  }
  return 0;
}

/* 1 표본함, 0 표본 안 함, -1 열기 실패(다시 시도 가능) */
static int do_sample(rg_host *h, int root, int fat, const char *path, rg_event *e,
                     const wchar_t *nt_path, uint32_t size_hint, uint32_t now) {
  HANDLE f;
  BY_HANDLE_FILE_INFORMATION bhi;
  uint64_t off[8];
  uint32_t len[8];
  uint32_t planned = 0;
  uint32_t size;
  uint32_t sec = now / 1000u;
  int nseg, i;
  int first_got = 0;
  uint32_t head_n = 0;
  int mismatch = -1;
  int magic_ok = 0;
  rg_pathinfo pi;
  (void)root;

  if (size_hint == 0) return 0;
  if (sec != h->sample_sec) {
    h->sample_sec = sec;
    h->sample_n = 0;
    h->sample_bytes = 0;
  }
  if (h->sample_n >= RG_SAMPLE_PER_SEC || h->sample_bytes >= RG_SAMPLE_BYTES_SEC) return 0;
  if (recent_hit(h, e, now)) return 0;

  nseg = rg_sample_plan(size_hint, off, len);
  if (nseg <= 0) return 0;
  for (i = 0; i < nseg; i++) planned += len[i];
  if (h->sample_bytes + planned > RG_SAMPLE_BYTES_SEC) return 0;

  f = CreateFileW(nt_path, GENERIC_READ,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  if (f == INVALID_HANDLE_VALUE) return -1;
  if (!GetFileInformationByHandle(f, &bhi)) {
    CloseHandle(f);
    return 0;
  }
  if (bhi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | RG_FILE_ATTRIBUTE_OFFLINE_ | RG_FILE_ATTRIBUTE_RECALL_)) {
    CloseHandle(f);
    return 0;
  }
  size = sat64(((uint64_t)bhi.nFileSizeHigh << 32) | bhi.nFileSizeLow);
  e->size = size;
  if (rg_preexist(h, rg_ft_sec(&bhi.ftCreationTime), fat, rg_wall_sec(), 0)) e->flags |= RG_F_PREEXIST;
  if (size == 0) { CloseHandle(f); return 0; }
  if (size != size_hint) {
    nseg = rg_sample_plan(size, off, len);
    if (nseg <= 0) { CloseHandle(f); return 0; }
    planned = 0;
    for (i = 0; i < nseg; i++) planned += len[i];
    if (h->sample_bytes + planned > RG_SAMPLE_BYTES_SEC) { CloseHandle(f); return 0; }
  }
  for (i = 0; i < nseg; i++) {
    LARGE_INTEGER li;
    DWORD got = 0;
    uint32_t q8;
    li.QuadPart = (int64_t)off[i];
    if (!SetFilePointerEx(f, li, NULL, FILE_BEGIN)) {
      e->ent_head = RG_ENT_NONE; e->ent_max = RG_ENT_NONE;
      CloseHandle(f);
      return 0;
    }
    if (!ReadFile(f, smp_buf, len[i], &got, NULL) || got == 0) {
      e->ent_head = RG_ENT_NONE; e->ent_max = RG_ENT_NONE;
      CloseHandle(f);
      return 0;
    }
    q8 = rg_entropy_q16(smp_buf, got) >> 8;
    if (q8 > 2048u) q8 = 2048u;
    if (i == 0) {
      e->ent_head = (uint16_t)q8;
      first_got = (int)got;
      head_n = got < sizeof smp_head ? got : (uint32_t)sizeof smp_head;
      memcpy(smp_head, smp_buf, head_n);
    }
    if (q8 > e->ent_max || e->ent_max == RG_ENT_NONE) e->ent_max = (uint16_t)q8;
    h->sample_bytes += got;
  }
  CloseHandle(f);
  h->sample_n++;
  e->flags |= RG_F_SAMPLED;
  if (e->kind != RG_EV_RENAME) recent_add(h, e, now); /* 이름부터 바꾸고 곧바로 내용을 바꾸는 파일을 놓치지 않는다 */

  rg_path_info(path, &pi);
  if (e->flags & RG_F_DOUBLE_EXT) {
    const char *base = path;
    const char *q;
    int n, i2, dot = -1;
    for (q = path; *q; q++) if (*q == '\\' || *q == '/') base = q + 1;
    n = (int)strlen(base);
    if (n > 1023) n = 1023;
    memcpy(smp_fake, base, (size_t)n);
    smp_fake[n] = 0;
    for (i2 = n - 1; i2 >= 0; i2--) {
      if (smp_fake[i2] == '.') { dot = i2; break; }
    }
    if (dot >= 0) smp_fake[dot] = 0;
    mismatch = rg_ext_mismatch(smp_fake, smp_head, head_n);
  } else {
    mismatch = rg_ext_mismatch(path, smp_head, head_n);
  }
  if (known_magic_hit(h, smp_head, head_n)) mismatch = -1;
  if (mismatch == 1) e->flags |= RG_F_MAGIC_BAD;
  else if (mismatch == 0) { e->flags |= RG_F_MAGIC_OK; magic_ok = 1; }

  if (size <= 16384u && (e->ext_id == 0 ? e->ext_hash == 0 :
      (e->ext_id == 20 || e->ext_id == 22 || e->ext_id == 24 || e->ext_id == 25))) {
    int score = rg_note_score(path, smp_buf, first_got > 0 ? (size_t)first_got : 0);
    e->flags |= RG_F_SMALLTEXT;
    if (score < 0) score = 0;
    if (score > 100) score = 100;
    e->aux = (uint16_t)score;
  }

  if (magic_ok && zip_ext((e->flags & RG_F_DOUBLE_EXT) ? pi.inner_ext_id : e->ext_id)) {
    uint32_t tail_len = size < RG_TAIL_BYTES ? size : RG_TAIL_BYTES;
    const uint8_t *tail = NULL;
    if (size <= 65536u) {
      tail = smp_buf;
      tail_len = (uint32_t)first_got;
    } else if (h->sample_bytes + tail_len <= RG_SAMPLE_BYTES_SEC) {
      LARGE_INTEGER li;
      DWORD got = 0;
      li.QuadPart = (int64_t)(size - tail_len);
      f = CreateFileW(nt_path, GENERIC_READ,
                      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
      if (f != INVALID_HANDLE_VALUE) {
        if (SetFilePointerEx(f, li, NULL, FILE_BEGIN) && ReadFile(f, smp_tail, tail_len, &got, NULL) && got == tail_len) {
          tail = smp_tail;
          h->sample_bytes += got;
        }
        CloseHandle(f);
      }
    }
    if (tail && !has_eocd(tail, tail_len)) e->flags |= RG_F_TAIL_BAD;
  }
  return 1;
}

static int sampler_emit_now2(rg_host *h, int root, const char *path_fields, const char *path_io,
                             const char *old, int kind, int src, uint32_t now,
                             int allow_sample, int allow_retry) {
  rg_event e;
  rg_pathinfo pi;
  WIN32_FILE_ATTRIBUTE_DATA fad;
  uint8_t raw[RG_EVENT_SIZE];
  uint32_t now_sec = rg_wall_sec();
  int attrs_ok = 0;
  int fat = 0;

  memset(&e, 0, sizeof e);
  e.t_ms = now;
  e.kind = (uint8_t)kind;
  e.src = (uint8_t)src;
  e.ent_head = RG_ENT_NONE;
  e.ent_max = RG_ENT_NONE;
  rg_event_set_path(&e, path_fields, old, rg_double_ext(path_fields));
  set_common(h, &e, root, path_fields);
  if (root >= 0 && root < h->nroots) fat = h->roots[root].fat;
  rg_path_info(path_fields, &pi);

  if (kind == RG_EV_DELETE) {
    uint32_t created = 0;
    int initial = 0;
    if (file_lookup_meta(h, pi.dir_hash, pi.name_hash, &e.size, &created, &initial)) {
      if (rg_preexist(h, created, fat, now_sec, initial)) e.flags |= RG_F_PREEXIST;
    }
    if (file_pre_lookup(h, pi.name_hash, &created, &initial)) {
      if (rg_preexist(h, created, fat, now_sec, initial)) e.flags |= RG_F_PREEXIST;
    }
  } else {
    attrs_ok = get_attrs(path_io, &fad);
    if (attrs_ok) {
      uint32_t created = rg_ft_sec(&fad.ftCreationTime);
      uint32_t old_created = 0, old_size = 0;
      int initial = 0;
      e.size = sat64(((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow);
      /* 훑을 때 적어 둔 만든 시각이 더 이르면 그 값을 쓴다(파일 시스템마다 만든 시각 갱신이 다르다). */
      if (file_lookup_meta(h, pi.dir_hash, pi.name_hash, &old_size, &old_created, &initial) &&
          old_created && (!created || old_created < created)) created = old_created;
      if (rg_preexist(h, created, fat, now_sec, initial)) e.flags |= RG_F_PREEXIST;
    }
    if (allow_sample && attrs_ok && e.size > 0 && !(e.flags & RG_F_EXCLUDED) &&
        !(fad.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT |
                                  RG_FILE_ATTRIBUTE_OFFLINE_ | RG_FILE_ATTRIBUTE_RECALL_))) {
      int r = do_sample(h, root, fat, path_fields, &e, smp_nt, e.size, now);
      if (r < 0 && allow_retry) return 1;
    }
  }
  incident_track_path(h, path_fields, &e);
  e.seq = (uint16_t)h->seq++;
  rg_event_put(raw, &e);
  eq_push(h, raw);
  return 0;
}

static int sampler_emit_now(rg_host *h, int root, const char *path, const char *old,
                            int kind, int src, uint32_t now, int allow_sample, int allow_retry) {
  return sampler_emit_now2(h, root, path, path, old, kind, src, now, allow_sample, allow_retry);
}

void emit_simple(rg_host *h, int root, const char *path_u8, int kind, int src, uint32_t now) {
  (void)sampler_emit_now(h, root, path_u8, NULL, kind, src, now, 0, 0);
}

void sampler_flush_path(rg_host *h, const char *path_u8, uint32_t now) {
  uint32_t len = (uint32_t)strlen(path_u8);
  uint32_t key = rg_hash_path(path_u8, len);
  int i;
  for (i = 0; i < RG_PENDING_MAX; i++) {
    rg_pending *p = &h->pend[i];
    if (p->used && p->key == key && path_same(p->path, path_u8)) {
      int kind = p->create_seen ? RG_EV_CREATE : RG_EV_MODIFY;
      int src = p->src;
      int rt = p->root;
      int no_sample = p->no_sample;
      p->used = 0;
      (void)sampler_emit_now(h, rt, path_u8, NULL, kind, src, now, !no_sample, 0);
      return;
    }
  }
}

void emit_delete(rg_host *h, int root, const char *path_u8, int src, uint32_t now) {
  sampler_flush_path(h, path_u8, now);
  (void)sampler_emit_now(h, root, path_u8, NULL, RG_EV_DELETE, src, now, 0, 0);
}

void emit_rename(rg_host *h, int root, const char *old_u8, const char *new_u8, uint32_t now) {
  file_carry(h, root, old_u8, new_u8);
  (void)sampler_emit_now(h, root, new_u8, old_u8, RG_EV_RENAME, RG_SRC_RDCW, now, 1, 0);
}

void emit_overflow(rg_host *h, uint32_t now) {
  rg_event e;
  uint8_t raw[RG_EVENT_SIZE];
  memset(&e, 0, sizeof e);
  e.t_ms = now;
  e.kind = RG_EV_OVERFLOW;
  e.src = RG_SRC_RDCW;
  e.ent_head = RG_ENT_NONE;
  e.ent_max = RG_ENT_NONE;
  e.seq = (uint16_t)h->seq++;
  rg_event_put(raw, &e);
  eq_push(h, raw);
}

void sampler_submit(rg_host *h, int root, const char *path_u8, int kind, int src, uint32_t now) {
  uint32_t len = (uint32_t)strlen(path_u8);
  uint32_t key;
  int i, freei = -1;
  if (len >= RG_PENDING_PATH) { /* 아주 긴 경로는 기다리지 않고 바로 본다 */
    (void)sampler_emit_now(h, root, path_u8, NULL, kind, src, now, 1, 0);
    return;
  }
  key = rg_hash_path(path_u8, len);
  for (i = 0; i < RG_PENDING_MAX; i++) {
    rg_pending *p = &h->pend[i];
    if (!p->used) { if (freei < 0) freei = i; continue; }
    if (p->key == key && path_same(p->path, path_u8)) {
      p->last_ms = now;
      if (kind == RG_EV_CREATE) p->create_seen = 1;
      if (src == RG_SRC_RDCW) p->src = RG_SRC_RDCW;
      return;
    }
  }
  if (freei < 0) {
    emit_simple(h, root, path_u8, kind, src, now);
    return;
  }
  {
    rg_pending *p = &h->pend[freei];
    memset(p, 0, sizeof *p);
    p->used = 1;
    p->kind = (uint8_t)kind;
    p->src = (uint8_t)src;
    p->root = (uint8_t)root;
    p->create_seen = kind == RG_EV_CREATE ? 1 : 0;
    p->key = key;
    p->first_ms = now;
    p->last_ms = now;
    p->path_len = (uint16_t)len;
    memcpy(p->path, path_u8, len + 1);
  }
}

void sampler_rename_flush(rg_host *h, int root, const char *old_u8, const char *new_u8, uint32_t now) {
  uint32_t len = (uint32_t)strlen(old_u8);
  uint32_t key = rg_hash_path(old_u8, len);
  int i;
  for (i = 0; i < RG_PENDING_MAX; i++) {
    rg_pending *p = &h->pend[i];
    if (p->used && p->key == key && path_same(p->path, old_u8)) {
      int kind = p->create_seen ? RG_EV_CREATE : RG_EV_MODIFY;
      int src = p->src;
      int rt = p->root;
      int no_sample = p->no_sample;
      char fields[RG_PENDING_PATH];
      memcpy(fields, p->path, sizeof fields);
      p->used = 0;
      (void)sampler_emit_now2(h, rt, fields, new_u8, NULL, kind, src, now, !no_sample, 0);
      return;
    }
  }
  (void)root;
}

void sampler_flush_due(rg_host *h, uint32_t now) {
  uint32_t start = rg_tick();
  int i;
  for (i = 0; i < RG_PENDING_MAX; i++) {
    rg_pending *p = &h->pend[i];
    int kind;
    int retry;
    if (!p->used) continue;
    if (p->retry_at) {
      if (!rg_tick_due(now, p->retry_at)) continue;
    } else {
      if (now - p->last_ms < 300u && now - p->first_ms < 1000u) continue;
    }
    kind = p->create_seen ? RG_EV_CREATE : RG_EV_MODIFY;
    if (p->no_sample) {
      emit_simple(h, p->root, p->path, kind, p->src, now);
      p->used = 0;
    } else {
      retry = sampler_emit_now(h, p->root, p->path, NULL, kind, p->src, now, 1, !p->retried);
      if (retry) {
        p->retry_at = rg_tick_after(now, 250u);
        p->retried = 1;
      } else {
        p->used = 0;
      }
    }
    if (rg_tick() - start >= 50u) return;
  }
}