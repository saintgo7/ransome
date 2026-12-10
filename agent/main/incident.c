#include "agent.h"
#include <wincrypt.h>

static uint32_t rnd_state = 0x12345678u;

static uint32_t rand32(void) {
  HCRYPTPROV prov;
  uint32_t v = 0;
  if (CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
    BOOL ok = CryptGenRandom(prov, sizeof v, (BYTE *)&v);
    CryptReleaseContext(prov, 0);
    if (ok) return v;
  }
  rnd_state ^= rnd_state << 13;
  rnd_state ^= rnd_state >> 17;
  rnd_state ^= rnd_state << 5;
  rnd_state ^= GetTickCount() ^ (uint32_t)rg_wall_ms();
  return rnd_state;
}

static uint32_t set_slot(uint64_t key) {
  uint32_t x = (uint32_t)(key ^ (key >> 32));
  x *= 2654435761u;
  return (x >> 16) & (RG_CAND_SLOTS - 1u);
}

static void set_clear(uint64_t *keys, uint8_t *used, uint32_t *count) {
  memset(used, 0, RG_CAND_SLOTS);
  (void)keys;
  *count = 0;
}

static void set_add(uint64_t *keys, uint8_t *used, uint32_t *count, uint64_t key) {
  uint32_t i = set_slot(key);
  uint32_t k;
  for (k = 0; k < RG_CAND_SLOTS; k++) {
    if (!used[i]) {
      used[i] = 1;
      keys[i] = key;
      (*count)++;
      return;
    }
    if (keys[i] == key) return;
    i = (i + 1u) & (RG_CAND_SLOTS - 1u);
  }
}

void incident_init(rg_host *h) {
  memset(&h->inc, 0, sizeof h->inc);
  set_clear(h->cand_keys, h->cand_used, &h->cand_count);
  set_clear(h->pend_keys, h->pend_used, &h->pend_count);
  h->npaths = 0;
  h->ncmd = 0;
}

static int path_candidate(const rg_event *e) {
  if (e->flags & RG_F_EXCLUDED) return 0;
  if (e->flags & RG_F_MAGIC_BAD) return 1;
  if (e->flags & RG_F_CANARY_BAD) return 1;
  if (e->kind == RG_EV_RENAME && (e->flags & RG_F_DOUBLE_EXT) && (e->flags & RG_F_DOC)) return 1;
  return 0;
}

void incident_track_path(rg_host *h, const char *path_u8, const rg_event *e) {
  wchar_t w[MAX_PATH];
  uint64_t key;
  int i, j;
  if (!path_u8 || !path_candidate(e)) return;
  rg_w_from_utf8(path_u8, w, MAX_PATH);
  if (!w[0]) return;
  if (e->flags & RG_F_DOUBLE_EXT) key = ((uint64_t)e->dir_hash << 32) | e->stem_hash;
  else key = ((uint64_t)e->dir_hash << 32) | e->name_hash;
  for (i = 0; i < h->npaths; i++) {
    if (h->path_keys[i] == key) {
      wchar_t tmp[MAX_PATH];
      uint64_t tk = h->path_keys[i];
      rg_w_copy(tmp, MAX_PATH, h->paths[i]);
      for (j = i; j > 0; j--) {
        rg_w_copy(h->paths[j], MAX_PATH, h->paths[j - 1]);
        h->path_keys[j] = h->path_keys[j - 1];
      }
      rg_w_copy(h->paths[0], MAX_PATH, tmp);
      h->path_keys[0] = tk;
      return;
    }
  }
  for (j = 19; j > 0; j--) {
    rg_w_copy(h->paths[j], MAX_PATH, h->paths[j - 1]);
    h->path_keys[j] = h->path_keys[j - 1];
  }
  rg_w_copy(h->paths[0], MAX_PATH, w);
  h->path_keys[0] = key;
  if (h->npaths < 20) h->npaths++;
}

const int32_t *rg_host_feat(const rg_host *h) { return h->feat_vec; }

int rg_host_path(const rg_host *h, int i, wchar_t out[MAX_PATH]) {
  if (i < 0 || i >= h->npaths) return 0;
  rg_w_copy(out, MAX_PATH, h->paths[i]);
  return 1;
}

void rg_host_note_cmd(rg_host *h, const wchar_t *cmdline) {
  int i;
  if (!cmdline) return;
  for (i = 0; i < h->ncmd; i++) if (rg_w_ieq(h->cmd[i], cmdline)) return;
  if (h->ncmd >= 5) return;
  rg_w_copy(h->cmd[h->ncmd], 260, cmdline);
  h->ncmd++;
}

int rg_host_cmd(const rg_host *h, int i, wchar_t out[260]) {
  if (i < 0 || i >= h->ncmd) return 0;
  rg_w_copy(out, 260, h->cmd[i]);
  return 1;
}

void incident_on_event(rg_host *h, const uint8_t raw[RG_EVENT_SIZE]) {
  rg_event e;
  uint64_t key;
  rg_event_get(raw, &e);
  if (e.kind == RG_EV_CMD_INHIBIT && e.aux == RG_CMD_DISK_LOCK) h->disk_lock = 1;
  if (!path_candidate(&e)) return;
  if (e.flags & RG_F_DOUBLE_EXT) key = ((uint64_t)e.dir_hash << 32) | e.stem_hash;
  else key = ((uint64_t)e.dir_hash << 32) | e.name_hash;
  if (h->inc.id) {
    set_add(h->cand_keys, h->cand_used, &h->cand_count, key);
    h->inc.files_est = h->cand_count;
  } else {
    set_add(h->pend_keys, h->pend_used, &h->pend_count, key);
  }
}

void incident_level(rg_host *h, int new_level, uint32_t now) {
  int old = h->inc.level;
  (void)now;
  h->inc.level = new_level;
  if (new_level > 0 && old == 0) {
    uint32_t id = 0;
    while (id == 0) id = rand32();
    h->inc.id = id;
    GetLocalTime(&h->inc.began);
    memcpy(h->cand_keys, h->pend_keys, sizeof h->cand_keys);
    memcpy(h->cand_used, h->pend_used, sizeof h->cand_used);
    h->cand_count = h->pend_count;
    h->inc.files_est = h->cand_count;
    set_clear(h->pend_keys, h->pend_used, &h->pend_count);
    h->inc.nsus = 0;
    h->inc.lan_sent = 0;
  } else if (new_level == 0 && old != 0) {
    h->inc.id = 0;
    h->inc.files_est = 0;
    h->inc.nsus = 0;
    h->inc.lan_sent = 0;
    h->npaths = 0;
    h->ncmd = 0;
    h->disk_lock = 0;
    h->damage = 0;
    set_clear(h->cand_keys, h->cand_used, &h->cand_count);
    set_clear(h->pend_keys, h->pend_used, &h->pend_count);
  }
  if (new_level > 0) {
    int i;
    for (i = 0; i < 9; i++) h->inc.fam[i] = h->verdict.fam[i];
  }
}

/* 잠긴 디스크는 다시 켤 때 열리지 않을 수 있어 켜 두는 편이 낫다. 다만 문서가 망가지고 있으면 멈추기가 먼저다.
   이 조건이 없으면 보통 랜섬웨어가 잠금 명령을 한 번 불러 멈추기 안내를 없앨 수 있다.
   협박문(F3)은 손상으로 치지 않는다: 디스크를 잠그는 공격도 협박문을 남기고, 그때는 켜 두는 쪽이 맞다 */
void incident_advice(rg_host *h) {
  int keep;
  if (h->inc.level > 0 && (h->verdict.fam[0] >= 25 || h->verdict.fam[1] >= 25 || h->verdict.fam[3] >= 25)) h->damage = 1;
  keep = h->inc.level > 0 && h->disk_lock && !h->damage;
  if (keep == h->inc.keep_on) return;
  h->inc.keep_on = keep;
  rg_out_line(h, keep ? "RG ADVICE keep-on" : "RG ADVICE stop", 0);
}

void incident_clear(rg_host *h) {
  h->ncmd = 0;
  h->disk_lock = 0;
  h->damage = 0;
  h->inc.keep_on = 0;
  h->inc.id = 0;
  h->inc.level = 0;
  h->inc.files_est = 0;
  h->inc.nsus = 0;
  h->inc.lan_sent = 0;
  h->npaths = 0;
  set_clear(h->cand_keys, h->cand_used, &h->cand_count);
  set_clear(h->pend_keys, h->pend_used, &h->pend_count);
}