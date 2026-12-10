#include "agent.h"

static wchar_t scan_dir[RG_FULL_MAXW] RG_BSS;
static wchar_t scan_pat[RG_FULL_MAXW] RG_BSS;
static wchar_t scan_full[RG_FULL_MAXW] RG_BSS;
static char scan_u8[32768] RG_BSS;

static uint32_t file_hkey(uint32_t d, uint32_t n) { return d * 16777619u ^ n; }

void scan_init(rg_host *h) {
  h->nfiles = 0;
  h->files_commit = 0;
  h->scan.active = 0;
  h->scan_q_head = 0;
  h->scan_q_n = 0;
  h->initial_pending = 0;
  memset(h->file_bucket, 0, sizeof h->file_bucket);
  memset(h->name_bucket, 0, sizeof h->name_bucket);
  memset(h->dir_slot, 0, sizeof h->dir_slot);
  if (!h->files) {
    h->files = (rg_file_ent *)VirtualAlloc(NULL, (size_t)RG_FILE_MAX * sizeof(rg_file_ent),
                                           MEM_RESERVE, PAGE_READWRITE);
  }
}

static int file_reserve(rg_host *h, uint32_t n) {
  uint32_t need, start;
  if (!h->files) return 0;
  need = n * (uint32_t)sizeof(rg_file_ent);
  if (need <= h->files_commit) return 1;
  need = (need + 4095u) & ~4095u;
  if (need > (uint32_t)RG_FILE_MAX * sizeof(rg_file_ent)) need = (uint32_t)RG_FILE_MAX * sizeof(rg_file_ent);
  start = h->files_commit;
  if (!VirtualAlloc((uint8_t *)h->files + start, need - start, MEM_COMMIT, PAGE_READWRITE)) return 0;
  h->files_commit = need;
  return 1;
}

static rg_file_ent *file_find(rg_host *h, uint32_t d, uint32_t n) {
  uint32_t b = file_hkey(d, n) & (RG_FILE_BUCKETS - 1u);
  uint32_t cur = (uint32_t)h->file_bucket[b];
  while (cur) {
    rg_file_ent *e = &h->files[cur - 1u];
    if (e->dir_hash == d && e->name_hash == n) return e;
    cur = e->next;
  }
  return NULL;
}

static rg_file_ent *file_upsert(rg_host *h, int root, const rg_pathinfo *pi,
                                uint32_t size, uint32_t mtime, uint32_t created) {
  uint32_t b = file_hkey(pi->dir_hash, pi->name_hash) & (RG_FILE_BUCKETS - 1u);
  uint32_t cur = (uint32_t)h->file_bucket[b];
  rg_file_ent *e = NULL;
  int was_used = 0;
  while (cur) {
    e = &h->files[cur - 1u];
    if (e->dir_hash == pi->dir_hash && e->name_hash == pi->name_hash) break;
    cur = e->next;
    e = NULL;
  }
  if (e) was_used = e->used;
  if (!e) {
    uint32_t idx;
    uint32_t nb;
    if (h->nfiles >= RG_FILE_MAX) return NULL;
    if (!file_reserve(h, h->nfiles + 1u)) return NULL;
    idx = h->nfiles++;
    e = &h->files[idx];
    memset(e, 0, sizeof *e);
    e->dir_hash = pi->dir_hash;
    e->name_hash = pi->name_hash;
    e->stem_hash = pi->stem_hash;
    e->ext_hash = pi->ext_hash;
    e->ext_id = pi->ext_id;
    e->ext2_id = pi->inner_ext_id;
    e->next = (uint32_t)h->file_bucket[b];
    h->file_bucket[b] = (int32_t)(idx + 1u);
    nb = pi->name_hash & (RG_FILE_BUCKETS - 1u);
    e->next_name = (uint32_t)h->name_bucket[nb];
    h->name_bucket[nb] = (int32_t)(idx + 1u);
  }
  e->size = size;
  e->mtime_sec = mtime;
  if (created) e->created_sec = created;
  e->root = (uint8_t)root;
  e->used = 1;
  e->seen = 1;
  if (h->scan.type == 1) e->pad = 1;
  else if (!was_used) e->pad = 0;
  return e;
}

int file_pre_lookup(rg_host *h, uint32_t name_hash, uint32_t *created_sec, int *initial) {
  uint32_t b = name_hash & (RG_FILE_BUCKETS - 1u);
  uint32_t cur = (uint32_t)h->name_bucket[b];
  uint32_t best = 0;
  int init = 0;
  if (!h->files) return 0;
  while (cur) {
    rg_file_ent *e = &h->files[cur - 1u];
    if (e->used && e->name_hash == name_hash && e->created_sec) {
      if (best == 0 || e->created_sec < best) best = e->created_sec;
      if (e->pad) init = 1;
    }
    cur = e->next_name;
  }
  if (!best) return 0;
  *created_sec = best;
  if (initial) *initial = init;
  return 1;
}

int file_lookup_meta(rg_host *h, uint32_t dir_hash, uint32_t name_hash,
                     uint32_t *size, uint32_t *created_sec, int *initial) {
  rg_file_ent *e;
  if (!h->files) return 0;
  e = file_find(h, dir_hash, name_hash);
  if (!e || !e->used) return 0;
  if (size) *size = e->size;
  if (created_sec) *created_sec = e->created_sec;
  if (initial) *initial = e->pad;
  return 1;
}

/* 이름을 바꿔도 같은 파일이다. 적어 둔 만든 시각을 새 이름으로 옮긴다(덮어쓸 때 만든 시각이 새로 바뀌는 파일 시스템이 있다) */
void file_carry(rg_host *h, int root, const char *old_u8, const char *new_u8) {
  rg_pathinfo a, b;
  rg_file_ent *e, *to;
  uint32_t size, mtime, created;
  uint8_t initial;
  if (!h->files) return;
  rg_path_info(old_u8, &a);
  rg_path_info(new_u8, &b);
  e = file_find(h, a.dir_hash, a.name_hash);
  if (!e || !e->used || !e->created_sec) return;
  size = e->size; mtime = e->mtime_sec; created = e->created_sec; initial = e->pad;
  to = file_find(h, b.dir_hash, b.name_hash);
  if (to && to->used && to->created_sec && to->created_sec <= created) { if (initial) to->pad = 1; return; }
  to = file_upsert(h, root, &b, size, mtime, created);
  if (to && initial) to->pad = 1;
}

static uint64_t dir_key_of(const rg_pathinfo *pi) {
  uint64_t k = ((uint64_t)pi->dir_hash << 32) | pi->name_hash;
  return k + 1u;
}

void scan_dir_remember(rg_host *h, const wchar_t *path) {
  rg_pathinfo pi;
  uint64_t key;
  uint32_t i, k, mask = RG_DIR_SLOTS - 1u;
  rg_path_to_u8(path, scan_u8, RG_PATH_MAXU8);
  rg_path_info(scan_u8, &pi);
  key = dir_key_of(&pi);
  if (key == 0) return;
  i = (uint32_t)(key * 11400714819323198485ULL) & mask;
  for (k = 0; k < RG_DIR_SLOTS; k++) {
    if (h->dir_slot[i] == 0) { h->dir_slot[i] = key; return; }
    if (h->dir_slot[i] == key) return;
    i = (i + 1u) & mask;
  }
}

int scan_dir_known(rg_host *h, const wchar_t *path) {
  rg_pathinfo pi;
  uint64_t key;
  uint32_t i, k, mask = RG_DIR_SLOTS - 1u;
  rg_path_to_u8(path, scan_u8, RG_PATH_MAXU8);
  rg_path_info(scan_u8, &pi);
  key = dir_key_of(&pi);
  i = (uint32_t)(key * 11400714819323198485ULL) & mask;
  for (k = 0; k < RG_DIR_SLOTS; k++) {
    if (h->dir_slot[i] == 0) return 0;
    if (h->dir_slot[i] == key) return 1;
    i = (i + 1u) & mask;
  }
  return 0;
}

void scan_queue_initial(rg_host *h) {
  int i;
  h->initial_pending = 0;
  for (i = 0; i < h->nroots; i++) {
    if (!h->roots[i].active) continue;
    if (h->scan_q_n >= 64) break;
    h->scan_q[(h->scan_q_head + h->scan_q_n) % 64].type = 1;
    h->scan_q[(h->scan_q_head + h->scan_q_n) % 64].root = (uint8_t)i;
    h->scan_q_n++;
    h->initial_pending++;
  }
}

void scan_queue_overflow(rg_host *h, int root) {
  int i;
  for (i = 0; i < h->scan_q_n; i++) {
    rg_scan_req *q = &h->scan_q[(h->scan_q_head + i) % 64];
    if (q->type == 2 && q->root == root) return;
  }
  if (h->scan.active && h->scan.type == 2 && h->scan.root == root) return;
  if (h->scan_q_n >= 64) return;
  h->scan_q[(h->scan_q_head + h->scan_q_n) % 64].type = 2;
  h->scan_q[(h->scan_q_head + h->scan_q_n) % 64].root = (uint8_t)root;
  h->scan_q_n++;
}

int scan_initial_done(rg_host *h) { return h->initial_pending == 0; }

static void scan_start_job(rg_host *h, int type, int root) {
  rg_scan_job *j = &h->scan;
  memset(j, 0, sizeof *j);
  j->active = 1;
  j->type = type;
  j->root = root;
  j->depth = 0;
  j->fr[0].dir_len = h->roots[root].path_len;
  j->fr[0].active = 0;
  rg_w_copy(scan_dir, RG_FULL_MAXW, h->roots[root].path);
  if (type == 2) {
    uint32_t i;
    for (i = 0; i < h->nfiles; i++) {
      if (h->files[i].used && h->files[i].root == root) h->files[i].seen = 0;
    }
  }
}

static void scan_emit_delete(rg_host *h, rg_file_ent *e, uint32_t now) {
  rg_event ev;
  uint8_t raw[RG_EVENT_SIZE];
  uint32_t now_sec = rg_wall_sec();
  int fat = h->roots[e->root].fat;
  memset(&ev, 0, sizeof ev);
  ev.t_ms = now;
  ev.kind = RG_EV_DELETE;
  ev.src = RG_SRC_SCAN;
  ev.dir_hash = e->dir_hash;
  ev.name_hash = e->name_hash;
  ev.stem_hash = e->stem_hash;
  ev.ext_hash = e->ext_hash;
  ev.ext_id = e->ext_id;
  ev.ext2_id = e->ext2_id;
  ev.size = e->size;
  ev.ent_head = RG_ENT_NONE;
  ev.ent_max = RG_ENT_NONE;
  {
    uint16_t cls = rg_event_class_ext(&ev);
    if (rg_ext_is_doc(cls)) ev.flags |= RG_F_DOC;
    if (rg_ext_is_lowent(cls)) ev.flags |= RG_F_LOWENT;
  }
  if (rg_preexist(h, e->created_sec, fat, now_sec, e->pad)) ev.flags |= RG_F_PREEXIST;
  ev.seq = (uint16_t)h->seq++;
  rg_event_put(raw, &ev);
  eq_push(h, raw);
}

static void scan_finish_job(rg_host *h, uint32_t now) {
  rg_scan_job *j = &h->scan;
  if (j->type == 2) {
    uint32_t i;
    for (i = 0; i < h->nfiles; i++) {
      rg_file_ent *e = &h->files[i];
      if (e->used && e->root == j->root && !e->seen) {
        scan_emit_delete(h, e, now);
        e->used = 0;
      }
    }
  } else if (j->type == 1) {
    if (h->initial_pending > 0) h->initial_pending--;
  }
  j->active = 0;
  j->depth = -1;
}

static uint32_t sat_size(uint32_t hi, uint32_t lo) {
  if (hi) return 0xFFFFFFFFu;
  return lo;
}

static void scan_one_file(rg_host *h, int root, const wchar_t *full, const WIN32_FIND_DATAW *fd, uint32_t now) {
  rg_pathinfo pi;
  uint32_t size = sat_size(fd->nFileSizeHigh, fd->nFileSizeLow);
  uint32_t mtime = rg_ft_sec(&fd->ftLastWriteTime);
  uint32_t created = rg_ft_sec(&fd->ftCreationTime);
  rg_file_ent *e;
  if (canary_is_path(h, root, full)) return;
  rg_path_to_u8(full, scan_u8, RG_PATH_MAXU8);
  rg_path_info(scan_u8, &pi);
  if (h->scan.type == 1) {
    file_upsert(h, root, &pi, size, mtime, created);
    return;
  }
  e = file_find(h, pi.dir_hash, pi.name_hash);
  if (!e) {
    e = file_upsert(h, root, &pi, size, mtime, created);
    if (e) sampler_submit(h, root, scan_u8, RG_EV_CREATE, RG_SRC_SCAN, now);
    return;
  }
  if (!e->used) {
    e->used = 1;
    e->seen = 1;
    e->pad = 0;
    e->size = size;
    e->mtime_sec = mtime;
    if (created) e->created_sec = created;
    sampler_submit(h, root, scan_u8, RG_EV_CREATE, RG_SRC_SCAN, now);
    return;
  }
  e->seen = 1;
  if (e->size != size || e->mtime_sec != mtime) {
    e->size = size;
    e->mtime_sec = mtime;
    if (created) e->created_sec = created;
    sampler_submit(h, root, scan_u8, RG_EV_MODIFY, RG_SRC_SCAN, now);
  }
}

void scan_slice(rg_host *h, uint32_t now) {
  uint32_t start = GetTickCount();
  uint32_t steps = 0;
  for (;;) {
    rg_scan_job *j = &h->scan;
    rg_scan_frame *f;
    int is_dir;
    if (!j->active) {
      rg_scan_req q;
      if (h->scan_q_n == 0) return;
      q = h->scan_q[h->scan_q_head];
      h->scan_q_head = (h->scan_q_head + 1) % 64;
      h->scan_q_n--;
      if (q.root >= h->nroots || !h->roots[q.root].active) {
        if (q.type == 1 && h->initial_pending > 0) h->initial_pending--;
        continue;
      }
      scan_start_job(h, q.type, q.root);
    }
    if (j->depth < 0) { scan_finish_job(h, now); continue; }
    f = &j->fr[j->depth];
    if (!f->active) {
      if (!rg_w_join(scan_pat, RG_FULL_MAXW, scan_dir, L"*")) {
        j->depth--;
        if (j->depth >= 0) scan_dir[j->fr[j->depth].dir_len] = 0;
        continue;
      }
      rg_nt_path(scan_full, RG_FULL_MAXW, scan_pat);
      f->find = FindFirstFileW(scan_full, &f->fd);
      if (f->find == INVALID_HANDLE_VALUE) {
        j->depth--;
        if (j->depth >= 0) scan_dir[j->fr[j->depth].dir_len] = 0;
        continue;
      }
      f->active = 1;
    } else {
      if (!FindNextFileW(f->find, &f->fd)) {
        FindClose(f->find);
        f->active = 0;
        j->depth--;
        if (j->depth >= 0) scan_dir[j->fr[j->depth].dir_len] = 0;
        continue;
      }
    }
    if ((f->fd.cFileName[0] == L'.' && f->fd.cFileName[1] == 0) ||
        (f->fd.cFileName[0] == L'.' && f->fd.cFileName[1] == L'.' && f->fd.cFileName[2] == 0)) {
      continue;
    }
    if (!rg_w_join(scan_full, RG_FULL_MAXW, scan_dir, f->fd.cFileName)) continue;
    is_dir = (f->fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (is_dir) {
      int reparse = (f->fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
      scan_dir_remember(h, scan_full);
      if (!reparse && j->depth + 1 < RG_SCAN_DEPTH) {
        rg_scan_frame *ch = &j->fr[j->depth + 1];
        int n = rg_w_len(scan_dir);
        int sep = n > 0 && scan_dir[n - 1] != L'\\' && scan_dir[n - 1] != L'/';
        int nl = rg_w_len(f->fd.cFileName);
        if (n + sep + nl < RG_FULL_MAXW - 1 && nl < RG_SCAN_NAMEW) {
          if (sep) scan_dir[n++] = L'\\';
          memcpy(scan_dir + n, f->fd.cFileName, (size_t)(nl + 1) * sizeof(wchar_t));
          ch->dir_len = (uint32_t)(n + nl);
          ch->active = 0;
          rg_w_copy(ch->name, RG_SCAN_NAMEW, f->fd.cFileName);
          j->depth++;
        }
      }
    } else {
      scan_one_file(h, j->root, scan_full, &f->fd, now);
    }
    steps++;
    if ((steps & 31u) == 0u && GetTickCount() - start >= 50u) return;
    if (GetTickCount() - start >= 50u) return;
  }
}