#include "rg_feat.h"

#include "rg_event.h"

#include <stddef.h>
#include <string.h>

#define RG_SEC_MS 1000u
#define RG_W600_MS 60000u
#define RG_D24_MS 3600000u
#define RG_SEC_CYCLE_MS 60000u
#define RG_W600_CYCLE_MS 600000u
#define RG_D24_CYCLE_MS 86400000u
#define RG_MAX_BACK_MS 5000u
#define RG_HALF_RANGE 0x80000000u
#define RG_PAIR_MS 60000
#define RG_NOTE_EXPIRE_MS 600000
#define RG_CAP_COUNT 65535u
#define RG_CAP_KB 2147483647u
#define RG_BMP_EXT_ID 26u
#define RG_HIENT_MIN 1664u
#define RG_HIENT_BMP_MIN 1920u

#define RG_COND_MAGIC 1u
#define RG_COND_HIENT 2u
#define RG_COND_TAIL 4u

typedef struct {
  uint32_t sec;
  uint32_t w600;
  uint32_t d24;
  uint32_t back;
  uint8_t late;
} rg_when;

#define RG_FEAT_TMP_HASH 0xB3156C4Eu /* rg_hash_path("tmp", 3) */

static uint32_t sat_add(uint32_t a, uint32_t b, uint32_t cap) {
  uint32_t s = a + b;
  if (s < a || s > cap) return cap;
  return s;
}

static int32_t cap_i32(uint64_t v, uint32_t cap) {
  return (int32_t)(v > (uint64_t)cap ? cap : (uint32_t)v);
}

static int32_t clamp_i32(int32_t v, int32_t lo, int32_t hi) {
  if (v < lo) return lo;
  if (v > hi) return hi;
  return v;
}

static uint32_t popcount32(uint32_t x) {
  x = x - ((x >> 1) & 0x55555555u);
  x = (x & 0x33333333u) + ((x >> 2) & 0x33333333u);
  x = (x + (x >> 4)) & 0x0F0F0F0Fu;
  return (x * 0x01010101u) >> 24;
}

static uint32_t popcount64(uint64_t x) {
  return popcount32((uint32_t)x) + popcount32((uint32_t)(x >> 32));
}

static void sec_clear(rg_feat *f, uint32_t idx) {
  memset(&f->sec[idx], 0, sizeof(f->sec[idx]));
}

static void w600_clear(rg_feat *f, uint32_t idx) {
  memset(&f->w600[idx], 0, sizeof(f->w600[idx]));
}

static void d24_clear(rg_feat *f, uint32_t idx) {
  memset(&f->d24[idx], 0, sizeof(f->d24[idx]));
}

/* 앞으로 d ms 전진. 지나간 칸을 비운다. */
static void advance(rg_feat *f, uint32_t d) {
  uint64_t old = f->now_ms;
  uint64_t now = old + (uint64_t)d;
  uint64_t ob;
  uint64_t nb;
  uint64_t i;

  f->now_ms = now;

  ob = old / RG_SEC_MS;
  nb = now / RG_SEC_MS;
  if (nb - ob >= RG_FEAT_SEC_N) {
    for (i = 0; i < RG_FEAT_SEC_N; i++) sec_clear(f, (uint32_t)i);
  } else {
    for (i = ob + 1u; i <= nb; i++) sec_clear(f, (uint32_t)(i % RG_FEAT_SEC_N));
  }

  ob = old / RG_W600_MS;
  nb = now / RG_W600_MS;
  if (nb - ob >= RG_FEAT_W600_N) {
    for (i = 0; i < RG_FEAT_W600_N; i++) w600_clear(f, (uint32_t)i);
  } else {
    for (i = ob + 1u; i <= nb; i++) w600_clear(f, (uint32_t)(i % RG_FEAT_W600_N));
  }

  ob = old / RG_D24_MS;
  nb = now / RG_D24_MS;
  if (nb - ob >= RG_FEAT_D24_N) {
    for (i = 0; i < RG_FEAT_D24_N; i++) d24_clear(f, (uint32_t)i);
  } else {
    for (i = ob + 1u; i <= nb; i++) d24_clear(f, (uint32_t)(i % RG_FEAT_D24_N));
  }
}

static void fill_current(rg_feat *f, rg_when *w) {
  w->sec = (uint32_t)((f->now_ms / RG_SEC_MS) % RG_FEAT_SEC_N);
  w->w600 = (uint32_t)((f->now_ms / RG_W600_MS) % RG_FEAT_W600_N);
  w->d24 = (uint32_t)((f->now_ms / RG_D24_MS) % RG_FEAT_D24_N);
  w->back = 0;
  w->late = 0;
}

static void fill_late(rg_feat *f, uint32_t back, rg_when *w) {
  uint32_t pos;

  pos = (uint32_t)(f->now_ms % RG_SEC_CYCLE_MS);
  w->sec = ((pos + RG_SEC_CYCLE_MS - back) / RG_SEC_MS) % RG_FEAT_SEC_N;
  pos = (uint32_t)(f->now_ms % RG_W600_CYCLE_MS);
  w->w600 = ((pos + RG_W600_CYCLE_MS - back) / RG_W600_MS) % RG_FEAT_W600_N;
  pos = (uint32_t)(f->now_ms % RG_D24_CYCLE_MS);
  w->d24 = ((pos + RG_D24_CYCLE_MS - back) / RG_D24_MS) % RG_FEAT_D24_N;
  w->back = back;
  w->late = 1;
}

/* push 의 시각 처리. 늦은 사건은 시계를 되돌리지 않는다. */
static void push_time(rg_feat *f, uint32_t t_ms, rg_when *w) {
  uint32_t d;
  uint32_t back;

  if (f->started == 0u) {
    f->started = 1u;
    f->head_raw = t_ms;
    f->now_ms = 0;
    fill_current(f, w);
    return;
  }

  d = t_ms - f->head_raw;
  if (d == 0u) {
    fill_current(f, w);
    return;
  }
  if (d < RG_HALF_RANGE) {
    advance(f, d);
    f->head_raw = t_ms;
    fill_current(f, w);
    return;
  }

  back = 0u - d;
  if (back <= RG_MAX_BACK_MS) {
    fill_late(f, back, w);
    return;
  }

  /* 2^31 이상 앞 또는 5000ms 넘게 뒤: 전체 초기화 */
  rg_feat_init(f);
  f->started = 1u;
  f->head_raw = t_ms;
  f->now_ms = 0;
  fill_current(f, w);
}

/* vector 의 시각 처리. 시계만 전진시킨다. */
static void vector_time(rg_feat *f, uint32_t now_ms) {
  uint32_t d;
  uint32_t back;

  if (f->started == 0u) {
    f->started = 1u;
    f->head_raw = now_ms;
    f->now_ms = 0;
    return;
  }

  d = now_ms - f->head_raw;
  if (d == 0u) return;
  if (d < RG_HALF_RANGE) {
    advance(f, d);
    f->head_raw = now_ms;
    return;
  }

  back = 0u - d;
  if (back <= RG_MAX_BACK_MS) return;

  rg_feat_init(f);
  f->started = 1u;
  f->head_raw = now_ms;
  f->now_ms = 0;
}

static int64_t event_time(const rg_feat *f, const rg_when *w) {
  if (w->late != 0u) return (int64_t)f->now_ms - (int64_t)w->back;
  return (int64_t)f->now_ms;
}

static int within_pair(int64_t a, int64_t b) {
  int64_t d = a - b;
  if (d < 0) d = -d;
  return d <= (int64_t)RG_PAIR_MS;
}

/* 조건 종류별 최근에 센 열쇠 64개 고리. 새로 넣으면 1. */
static int dedupe_take(rg_feat *f, uint32_t cond, uint32_t dir_hash, uint32_t key) {
  rg_feat_key *ring = f->dedupe[cond];
  uint32_t i;
  uint32_t idx;

  for (i = 0; i < RG_FEAT_RING_N; i++) {
    if (ring[i].valid != 0u && ring[i].dir_hash == dir_hash && ring[i].key == key) return 0;
  }
  idx = f->dedupe_head[cond];
  ring[idx].dir_hash = dir_hash;
  ring[idx].key = key;
  ring[idx].valid = 1u;
  f->dedupe_head[cond] = (uint8_t)((idx + 1u) % RG_FEAT_RING_N);
  return 1;
}

static uint32_t file_key(const rg_event *e) {
  if ((e->flags & RG_F_DOUBLE_EXT) != 0u || e->ext_id == 0u) return e->stem_hash;
  return e->name_hash;
}

static void count_new(rg_feat *f, const rg_feat_nf *nf, const rg_when *w) {
  if ((nf->cond & RG_COND_MAGIC) != 0u &&
      dedupe_take(f, 0, nf->dir_hash, nf->file_key) != 0) {
    f->sec[w->sec].mm = sat_add(f->sec[w->sec].mm, 1u, RG_CAP_COUNT);
    f->w600[w->w600].mm = sat_add(f->w600[w->w600].mm, 1u, RG_CAP_COUNT);
    f->d24[w->d24].mm = sat_add(f->d24[w->d24].mm, 1u, RG_CAP_COUNT);
  }
  if ((nf->cond & RG_COND_HIENT) != 0u &&
      dedupe_take(f, 1, nf->dir_hash, nf->file_key) != 0) {
    f->sec[w->sec].hient = sat_add(f->sec[w->sec].hient, 1u, RG_CAP_COUNT);
    f->d24[w->d24].hient = sat_add(f->d24[w->d24].hient, 1u, RG_CAP_COUNT);
  }
  if ((nf->cond & RG_COND_TAIL) != 0u &&
      dedupe_take(f, 2, nf->dir_hash, nf->file_key) != 0) {
    f->sec[w->sec].tail = sat_add(f->sec[w->sec].tail, 1u, RG_CAP_COUNT);
  }
}

static void count_old(rg_feat *f, const rg_event *e, const rg_when *w, int u, uint8_t cond) {
  uint32_t key;

  if (u == 0) return;
  key = file_key(e);
  if ((cond & RG_COND_MAGIC) != 0u && dedupe_take(f, 0, e->dir_hash, key) != 0) {
    f->sec[w->sec].mm = sat_add(f->sec[w->sec].mm, 1u, RG_CAP_COUNT);
    f->w600[w->w600].mm = sat_add(f->w600[w->w600].mm, 1u, RG_CAP_COUNT);
    f->d24[w->d24].mm = sat_add(f->d24[w->d24].mm, 1u, RG_CAP_COUNT);
  }
  if ((cond & RG_COND_HIENT) != 0u && dedupe_take(f, 1, e->dir_hash, key) != 0) {
    f->sec[w->sec].hient = sat_add(f->sec[w->sec].hient, 1u, RG_CAP_COUNT);
    f->d24[w->d24].hient = sat_add(f->d24[w->d24].hient, 1u, RG_CAP_COUNT);
  }
  if ((cond & RG_COND_TAIL) != 0u && dedupe_take(f, 2, e->dir_hash, key) != 0) {
    f->sec[w->sec].tail = sat_add(f->sec[w->sec].tail, 1u, RG_CAP_COUNT);
  }
}

static int find_del_bad(rg_feat *f, const rg_feat_nf *nf) {
  uint32_t i;
  uint32_t idx;
  const rg_feat_del *d;

  for (i = 0; i < RG_FEAT_PAIR_N; i++) {
    idx = ((uint32_t)f->del_head + RG_FEAT_PAIR_N - 1u - i) % RG_FEAT_PAIR_N;
    d = &f->del[idx];
    if (d->valid == 0u || d->paired_bad != 0u) continue;
    if (d->dir_hash != nf->dir_hash) continue;
    if (d->name_hash != nf->stem_hash && d->name_hash != nf->name_hash) continue;
    if (!within_pair(d->t, nf->t)) continue;
    return (int)idx;
  }
  return -1;
}

static int find_del_cd(rg_feat *f, const rg_feat_nf *nf) {
  uint32_t i;
  uint32_t idx;
  const rg_feat_del *d;

  if (nf->ext_id != 0u && nf->dbl_ext == 0u) return -1;
  for (i = 0; i < RG_FEAT_PAIR_N; i++) {
    idx = ((uint32_t)f->del_head + RG_FEAT_PAIR_N - 1u - i) % RG_FEAT_PAIR_N;
    d = &f->del[idx];
    if (d->valid == 0u || d->paired_cd != 0u) continue;
    if (d->dir_hash != nf->dir_hash) continue;
    if (d->name_hash != nf->stem_hash) continue;
    if (!within_pair(d->t, nf->t)) continue;
    return (int)idx;
  }
  return -1;
}

static int find_nf_bad(rg_feat *f, const rg_feat_del *d) {
  uint32_t i;
  uint32_t idx;
  const rg_feat_nf *nf;

  for (i = 0; i < RG_FEAT_PAIR_N; i++) {
    idx = ((uint32_t)f->nf_head + RG_FEAT_PAIR_N - 1u - i) % RG_FEAT_PAIR_N;
    nf = &f->nf[idx];
    if (nf->valid == 0u || nf->u == 0u || nf->paired_bad != 0u) continue;
    if (nf->dir_hash != d->dir_hash) continue;
    if (d->name_hash != nf->stem_hash && d->name_hash != nf->name_hash) continue;
    if (!within_pair(d->t, nf->t)) continue;
    return (int)idx;
  }
  return -1;
}

static int find_nf_cd(rg_feat *f, const rg_feat_del *d) {
  uint32_t i;
  uint32_t idx;
  const rg_feat_nf *nf;

  for (i = 0; i < RG_FEAT_PAIR_N; i++) {
    idx = ((uint32_t)f->nf_head + RG_FEAT_PAIR_N - 1u - i) % RG_FEAT_PAIR_N;
    nf = &f->nf[idx];
    if (nf->valid == 0u || nf->u == 0u || nf->paired_cd != 0u) continue;
    if (nf->ext_id != 0u && nf->dbl_ext == 0u) continue;
    if (nf->dir_hash != d->dir_hash) continue;
    if (d->name_hash != nf->stem_hash) continue;
    if (!within_pair(d->t, nf->t)) continue;
    return (int)idx;
  }
  return -1;
}

static void new_file_event(rg_feat *f, const rg_event *e, const rg_when *w, int u, uint8_t cond) {
  rg_feat_nf *nf = &f->nf[f->nf_head];
  int idx;

  f->nf_head = (uint16_t)((f->nf_head + 1u) % RG_FEAT_PAIR_N);
  nf->dir_hash = e->dir_hash;
  nf->name_hash = e->name_hash;
  nf->stem_hash = e->stem_hash;
  nf->file_key = file_key(e);
  nf->t = event_time(f, w);
  nf->ext_id = e->ext_id;
  nf->cond = cond;
  nf->u = (uint8_t)(u != 0);
  nf->dbl_ext = (uint8_t)((e->flags & RG_F_DOUBLE_EXT) != 0u);
  nf->paired_bad = 0u;
  nf->paired_cd = 0u;
  nf->valid = 1u;

  if (u == 0) return;

  idx = find_del_bad(f, nf);
  if (idx >= 0) {
    nf->paired_bad = 1u;
    f->del[idx].paired_bad = 1u;
    count_new(f, nf, w);
  }

  idx = find_del_cd(f, nf);
  if (idx >= 0) {
    nf->paired_cd = 1u;
    f->del[idx].paired_cd = 1u;
    f->sec[w->sec].cdpair = sat_add(f->sec[w->sec].cdpair, 1u, RG_CAP_COUNT);
  }
}

static void delete_event(rg_feat *f, const rg_event *e, const rg_when *w) {
  rg_feat_del *d = &f->del[f->del_head];
  int idx;

  f->del_head = (uint16_t)((f->del_head + 1u) % RG_FEAT_PAIR_N);
  d->dir_hash = e->dir_hash;
  d->name_hash = e->name_hash;
  d->t = event_time(f, w);
  d->paired_bad = 0u;
  d->paired_cd = 0u;
  d->valid = 1u;

  idx = find_nf_bad(f, d);
  if (idx >= 0) {
    f->nf[idx].paired_bad = 1u;
    d->paired_bad = 1u;
    count_new(f, &f->nf[idx], w);
  }

  idx = find_nf_cd(f, d);
  if (idx >= 0) {
    f->nf[idx].paired_cd = 1u;
    d->paired_cd = 1u;
    f->sec[w->sec].cdpair = sat_add(f->sec[w->sec].cdpair, 1u, RG_CAP_COUNT);
  }
}

static void resample_event(rg_feat *f, const rg_event *e, uint8_t cond) {
  uint32_t i;
  uint32_t idx;
  rg_feat_nf *nf;

  for (i = 0; i < RG_FEAT_PAIR_N; i++) {
    idx = ((uint32_t)f->nf_head + RG_FEAT_PAIR_N - 1u - i) % RG_FEAT_PAIR_N;
    nf = &f->nf[idx];
    if (nf->valid == 0u) continue;
    if (nf->dir_hash == e->dir_hash && nf->name_hash == e->name_hash) {
      nf->cond = cond;
      return;
    }
  }
}

static void note_expire(rg_feat *f) {
  uint32_t i;
  int64_t now = (int64_t)f->now_ms;

  for (i = 0; i < RG_FEAT_NOTE_N; i++) {
    if (f->note[i].valid != 0u && now - f->note[i].last >= (int64_t)RG_NOTE_EXPIRE_MS) {
      f->note[i].valid = 0u;
    }
  }
}

static void note_add(rg_feat *f, const rg_event *e, int64_t t) {
  uint32_t i;
  int slot = -1;
  int oldest = 0;
  uint64_t bit = (uint64_t)1u << (e->dir_hash % 64u);

  note_expire(f);

  for (i = 0; i < RG_FEAT_NOTE_N; i++) {
    if (f->note[i].valid != 0u && f->note[i].name_hash == e->name_hash) {
      slot = (int)i;
      break;
    }
  }
  if (slot >= 0) {
    f->note[slot].dirs |= bit;
    if (t > f->note[slot].last) f->note[slot].last = t;
    return;
  }

  for (i = 0; i < RG_FEAT_NOTE_N; i++) {
    if (f->note[i].valid == 0u) {
      slot = (int)i;
      break;
    }
  }
  if (slot < 0) {
    for (i = 1; i < RG_FEAT_NOTE_N; i++) {
      if (f->note[i].last < f->note[oldest].last) oldest = (int)i;
    }
    slot = oldest;
  }

  f->note[slot].name_hash = e->name_hash;
  f->note[slot].dirs = bit;
  f->note[slot].last = t;
  f->note[slot].valid = 1u;
}

void rg_feat_init(rg_feat *f) {
  memset(f, 0, sizeof(*f));
  f->age_s = 86400;
}

void rg_feat_set_ctx(rg_feat *f, int32_t wr_kbps, int32_t age_s, int32_t loc,
                     int32_t src_caps, int32_t elevated) {
  f->wr_kbps = clamp_i32(wr_kbps, 0, 1000000);
  f->age_s = clamp_i32(age_s, 0, 86400);
  f->loc = clamp_i32(loc, 0, 6);
  f->src_caps = clamp_i32(src_caps, 0, 127);
  f->elevated = clamp_i32(elevated, 0, 1);
}

void rg_feat_push(rg_feat *f, const uint8_t ev[48]) {
  rg_event e;
  rg_when w;
  uint16_t cls;
  uint8_t cond = 0;
  int u;
  int d;
  int64_t t;

  if (rg_event_check(ev) < 0) return;
  rg_event_get(ev, &e);
  push_time(f, e.t_ms, &w);

  u = (e.flags & RG_F_EXCLUDED) == 0u;
  d = (e.flags & RG_F_DOC) != 0u;
  cls = rg_event_class_ext(&e);

  if ((e.flags & RG_F_MAGIC_BAD) != 0u) cond |= RG_COND_MAGIC;
  if ((e.flags & RG_F_SAMPLED) != 0u && (e.flags & RG_F_LOWENT) != 0u &&
      (uint32_t)e.ent_max >= (cls == RG_BMP_EXT_ID ? RG_HIENT_BMP_MIN : RG_HIENT_MIN)) {
    cond |= RG_COND_HIENT;
  }
  if ((e.flags & RG_F_TAIL_BAD) != 0u) cond |= RG_COND_TAIL;

  if (u != 0 && (e.flags & RG_F_SAMPLED) != 0u && f->sec[w.sec].sampled < UINT32_MAX) {
    f->sec[w.sec].sampled++;
    f->sec[w.sec].ent_sum += (uint64_t)e.ent_head;
  }

  if ((e.flags & RG_F_CANARY) != 0u) {
    if (e.kind == RG_EV_DELETE) {
      f->w600[w.w600].canary_del = sat_add(f->w600[w.w600].canary_del, 1u, RG_CAP_COUNT);
    } else if (e.kind == RG_EV_RENAME ||
               (e.kind == RG_EV_MODIFY && (e.flags & RG_F_CANARY_BAD) != 0u)) {
      f->w600[w.w600].canary_hit = sat_add(f->w600[w.w600].canary_hit, 1u, RG_CAP_COUNT);
    }
  }

  t = event_time(f, &w);

  switch (e.kind) {
    case RG_EV_MODIFY:
      if (d != 0 && u != 0) {
        f->sec[w.sec].mod_doc = sat_add(f->sec[w.sec].mod_doc, 1u, RG_CAP_COUNT);
        f->sec[w.sec].mdr = sat_add(f->sec[w.sec].mdr, 1u, UINT32_MAX);
        f->sec[w.sec].dirs |= (uint64_t)1u << (e.dir_hash % 64u);
        f->sec[w.sec].exts |= (uint32_t)1u << (cls % 32u);
        f->sec[w.sec].mod_kb = sat_add(f->sec[w.sec].mod_kb, e.size / 1024u, RG_CAP_KB);
        if ((e.flags & RG_F_PREEXIST) != 0u) {
          f->sec[w.sec].preexist = sat_add(f->sec[w.sec].preexist, 1u, RG_CAP_COUNT);
        }
      }
      if (u != 0 && (e.flags & RG_F_SMALLTEXT) != 0u) {
        uint32_t v = e.aux > 100u ? 100u : (uint32_t)e.aux;
        if (v > f->sec[w.sec].note_max) f->sec[w.sec].note_max = (uint8_t)v;
      }
      if ((e.flags & RG_F_PREEXIST) != 0u) {
        count_old(f, &e, &w, u, cond);
      } else {
        resample_event(f, &e, cond);
      }
      break;

    case RG_EV_CREATE:
      if (u != 0) {
        f->sec[w.sec].create = sat_add(f->sec[w.sec].create, 1u, RG_CAP_COUNT);
        if ((e.flags & RG_F_DOUBLE_EXT) != 0u) {
          f->sec[w.sec].dblext = sat_add(f->sec[w.sec].dblext, 1u, RG_CAP_COUNT);
        }
        if (e.ext_id == 0u && e.ext_hash != 0u && e.ext_hash != RG_FEAT_TMP_HASH) { /* .tmp 는 저장하는 동안 잠깐 생긴다 */
          uint32_t bin = e.ext_hash % RG_FEAT_NEWEXT_N;
          f->sec[w.sec].newext[bin] = sat_add(f->sec[w.sec].newext[bin], 1u, RG_CAP_COUNT);
        }
        if ((e.flags & RG_F_SMALLTEXT) != 0u) {
          uint32_t v = e.aux > 100u ? 100u : (uint32_t)e.aux;
          if (v > f->sec[w.sec].note_max) f->sec[w.sec].note_max = (uint8_t)v;
          if (e.aux >= 40u) note_add(f, &e, t);
        }
      }
      new_file_event(f, &e, &w, u, cond);
      break;

    case RG_EV_DELETE:
      if (u != 0) {
        f->sec[w.sec].delete_ = sat_add(f->sec[w.sec].delete_, 1u, RG_CAP_COUNT);
      }
      if (d != 0 && u != 0) {
        f->sec[w.sec].mdr = sat_add(f->sec[w.sec].mdr, 1u, UINT32_MAX);
        f->sec[w.sec].dirs |= (uint64_t)1u << (e.dir_hash % 64u);
        f->sec[w.sec].exts |= (uint32_t)1u << (cls % 32u);
        if ((e.flags & RG_F_PREEXIST) != 0u) {
          f->sec[w.sec].preexist = sat_add(f->sec[w.sec].preexist, 1u, RG_CAP_COUNT);
        }
        delete_event(f, &e, &w);
      }
      break;

    case RG_EV_RENAME:
      if (u != 0) {
        f->sec[w.sec].rename = sat_add(f->sec[w.sec].rename, 1u, RG_CAP_COUNT);
        if ((e.flags & RG_F_DOUBLE_EXT) != 0u) {
          f->sec[w.sec].dblext = sat_add(f->sec[w.sec].dblext, 1u, RG_CAP_COUNT);
        }
        if (e.ext_id == 0u && e.ext_hash != 0u) {
          uint32_t bin = e.ext_hash % RG_FEAT_NEWEXT_N;
          f->sec[w.sec].newext[bin] = sat_add(f->sec[w.sec].newext[bin], 1u, RG_CAP_COUNT);
        }
        if (d != 0 && e.ext_id == 0u) {
          f->sec[w.sec].ren_unk = sat_add(f->sec[w.sec].ren_unk, 1u, RG_CAP_COUNT);
        }
      }
      if (d != 0 && u != 0) {
        f->sec[w.sec].mdr = sat_add(f->sec[w.sec].mdr, 1u, UINT32_MAX);
        f->sec[w.sec].dirs |= (uint64_t)1u << (e.dir_hash % 64u);
        if ((e.flags & RG_F_PREEXIST) != 0u) {
          f->sec[w.sec].preexist = sat_add(f->sec[w.sec].preexist, 1u, RG_CAP_COUNT);
        }
      }
      if ((e.flags & RG_F_PREEXIST) != 0u) {
        count_old(f, &e, &w, u, cond);
      } else {
        new_file_event(f, &e, &w, u, cond);
      }
      break;

    case RG_EV_OVERFLOW:
      f->sec[w.sec].overflow = sat_add(f->sec[w.sec].overflow, 1u, RG_CAP_COUNT);
      break;

    case RG_EV_PROC_START:
      f->sec[w.sec].proc_new = sat_add(f->sec[w.sec].proc_new, 1u, RG_CAP_COUNT);
      if ((e.aux & RG_AUX_SCRIPT_HOST) != 0u) {
        f->sec[w.sec].script_host = sat_add(f->sec[w.sec].script_host, 1u, RG_CAP_COUNT);
      }
      if ((e.aux & RG_AUX_LLM_RUNTIME) != 0u) {
        f->w600[w.w600].llm = sat_add(f->w600[w.w600].llm, 1u, RG_CAP_COUNT);
      }
      break;

    case RG_EV_CMD_INHIBIT:
      f->w600[w.w600].inhibit = sat_add(f->w600[w.w600].inhibit, 1u, RG_CAP_COUNT);
      break;

    case RG_EV_NET_LLM:
      f->w600[w.w600].llm = sat_add(f->w600[w.w600].llm, 1u, RG_CAP_COUNT);
      break;

    case RG_EV_USER_ACK:
      if (f->have_ack == 0u || t > f->last_ack) {
        f->last_ack = t;
        f->have_ack = 1u;
      }
      break;

    case RG_EV_SELF_TAMPER:
      f->w600[w.w600].tamper = sat_add(f->w600[w.w600].tamper, 1u, RG_CAP_COUNT);
      break;

    default:
      break;
  }
}

static uint64_t sec_sum(const rg_feat *f, size_t off) {
  uint64_t s = 0;
  uint32_t i;

  for (i = 0; i < RG_FEAT_SEC_N; i++) {
    uint32_t v;
    memcpy(&v, (const uint8_t *)&f->sec[i] + off, sizeof(v));
    s += v;
  }
  return s;
}

static uint64_t sec_sum64(const rg_feat *f, size_t off) {
  uint64_t s = 0;
  uint32_t i;

  for (i = 0; i < RG_FEAT_SEC_N; i++) {
    uint64_t v;
    memcpy(&v, (const uint8_t *)&f->sec[i] + off, sizeof(v));
    s += v;
  }
  return s;
}

static uint64_t w600_sum(const rg_feat *f, size_t off) {
  uint64_t s = 0;
  uint32_t i;

  for (i = 0; i < RG_FEAT_W600_N; i++) {
    uint32_t v;
    memcpy(&v, (const uint8_t *)&f->w600[i] + off, sizeof(v));
    s += v;
  }
  return s;
}

static uint64_t d24_sum(const rg_feat *f, size_t off) {
  uint64_t s = 0;
  uint32_t i;

  for (i = 0; i < RG_FEAT_D24_N; i++) {
    uint32_t v;
    memcpy(&v, (const uint8_t *)&f->d24[i] + off, sizeof(v));
    s += v;
  }
  return s;
}

void rg_feat_vector(rg_feat *f, uint32_t now_ms, int32_t out[RG_NFEAT]) {
  uint32_t i;
  uint32_t idx;
  uint32_t s10 = 0;
  uint32_t mm10 = 0;
  uint64_t dirs = 0;
  uint32_t exts = 0;
  uint32_t note_max = 0;
  uint32_t note_dirs = 0;
  uint64_t sampled;
  uint64_t ent_sum;
  uint64_t mdr;
  uint64_t v;

  vector_time(f, now_ms);
  note_expire(f);

  idx = (uint32_t)((f->now_ms / RG_SEC_MS) % RG_FEAT_SEC_N);
  for (i = 0; i < 10u; i++) {
    uint32_t b = (idx + RG_FEAT_SEC_N - i) % RG_FEAT_SEC_N;
    s10 += f->sec[b].mod_doc;
    mm10 += f->sec[b].mm;
  }

  for (i = 0; i < RG_FEAT_SEC_N; i++) {
    dirs |= f->sec[i].dirs;
    exts |= f->sec[i].exts;
    if (f->sec[i].note_max > note_max) note_max = f->sec[i].note_max;
  }

  sampled = sec_sum(f, offsetof(rg_feat_sec, sampled));
  ent_sum = sec_sum64(f, offsetof(rg_feat_sec, ent_sum));
  mdr = sec_sum(f, offsetof(rg_feat_sec, mdr));

  out[0] = cap_i32(s10, RG_CAP_COUNT);
  out[1] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, mod_doc)), RG_CAP_COUNT);
  out[2] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, create)), RG_CAP_COUNT);
  out[3] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, delete_)), RG_CAP_COUNT);
  out[4] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, rename)), RG_CAP_COUNT);
  out[5] = (int32_t)popcount64(dirs);
  out[6] = (int32_t)popcount32(exts);
  out[7] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, overflow)), RG_CAP_COUNT);
  out[8] = cap_i32(mm10, RG_CAP_COUNT);
  out[9] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, mm)), RG_CAP_COUNT);
  out[10] = cap_i32(w600_sum(f, offsetof(rg_feat_w600, mm)), RG_CAP_COUNT);
  out[11] = cap_i32(d24_sum(f, offsetof(rg_feat_d24, mm)), RG_CAP_COUNT);
  out[12] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, hient)), RG_CAP_COUNT);
  out[13] = cap_i32(sampled, RG_CAP_COUNT);
  out[14] = (int32_t)((1000u * (uint32_t)out[9]) /
                       (uint32_t)(out[13] > 0 ? out[13] : 1));
  if (out[14] > 1000) out[14] = 1000;
  out[15] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, preexist)), RG_CAP_COUNT);
  v = mdr == 0u ? 1u : mdr;
  v = (1000u * (uint32_t)out[15]) / v;
  out[16] = cap_i32(v, 1000u);
  if (sampled == 0u) {
    out[17] = 0;
  } else {
    out[17] = cap_i32(ent_sum / sampled, 2048u);
  }
  out[18] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, tail)), RG_CAP_COUNT);
  out[19] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, dblext)), RG_CAP_COUNT);
  v = 0;
  for (i = 0; i < RG_FEAT_NEWEXT_N; i++) {
    uint64_t s = sec_sum(f, offsetof(rg_feat_sec, newext) + (size_t)i * sizeof(uint32_t));
    if (s > v) v = s;
  }
  out[20] = cap_i32(v, RG_CAP_COUNT);
  out[21] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, ren_unk)), RG_CAP_COUNT);
  out[22] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, cdpair)), RG_CAP_COUNT);
  out[23] = cap_i32(w600_sum(f, offsetof(rg_feat_w600, canary_hit)), RG_CAP_COUNT);
  out[24] = cap_i32(w600_sum(f, offsetof(rg_feat_w600, canary_del)), RG_CAP_COUNT);
  out[25] = (int32_t)note_max;
  for (i = 0; i < RG_FEAT_NOTE_N; i++) {
    if (f->note[i].valid != 0u) {
      uint32_t bits = popcount64(f->note[i].dirs);
      if (bits > note_dirs) note_dirs = bits;
    }
  }
  out[26] = (int32_t)note_dirs;
  out[27] = cap_i32(w600_sum(f, offsetof(rg_feat_w600, inhibit)), RG_CAP_COUNT);
  out[28] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, proc_new)), RG_CAP_COUNT);
  out[29] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, script_host)), RG_CAP_COUNT);
  out[30] = cap_i32(w600_sum(f, offsetof(rg_feat_w600, llm)), RG_CAP_COUNT);
  out[31] = f->wr_kbps;
  out[32] = f->age_s;
  out[33] = f->loc;
  out[34] = cap_i32(sec_sum(f, offsetof(rg_feat_sec, mod_kb)), RG_CAP_KB);
  if (f->have_ack == 0u) {
    out[35] = 86400;
  } else {
    int64_t age = (int64_t)f->now_ms - f->last_ack;
    out[35] = age <= 0 ? 0 : cap_i32((uint64_t)age / 1000u, 86400u);
  }
  out[36] = f->src_caps;
  out[37] = f->elevated;
  out[38] = cap_i32(w600_sum(f, offsetof(rg_feat_w600, tamper)), RG_CAP_COUNT);
  out[39] = cap_i32(d24_sum(f, offsetof(rg_feat_d24, hient)), RG_CAP_COUNT);
}