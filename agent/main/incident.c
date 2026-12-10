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
}

void incident_on_event(rg_host *h, const uint8_t raw[RG_EVENT_SIZE]) {
  rg_event e;
  uint64_t key;
  int candidate = 0;
  rg_event_get(raw, &e);
  if (e.flags & RG_F_MAGIC_BAD) candidate = 1;
  if (e.flags & RG_F_CANARY_BAD) candidate = 1;
  if (e.kind == RG_EV_RENAME && (e.flags & RG_F_DOUBLE_EXT) && (e.flags & RG_F_DOC)) candidate = 1;
  if (!candidate) return;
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
    set_clear(h->cand_keys, h->cand_used, &h->cand_count);
    set_clear(h->pend_keys, h->pend_used, &h->pend_count);
  }
  if (new_level > 0) {
    int i;
    for (i = 0; i < 9; i++) h->inc.fam[i] = h->verdict.fam[i];
  }
}

void incident_clear(rg_host *h) {
  h->inc.id = 0;
  h->inc.level = 0;
  h->inc.files_est = 0;
  h->inc.nsus = 0;
  h->inc.lan_sent = 0;
  set_clear(h->cand_keys, h->cand_used, &h->cand_count);
  set_clear(h->pend_keys, h->pend_used, &h->pend_count);
}