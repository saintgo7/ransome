#include "agent.h"
#include "rg_magic.h"

#define CANARY_DATA_LEN 4096u
#define CANARY_NAME_LEN 13u
#define CANARY_SIZE (30u + CANARY_NAME_LEN + CANARY_DATA_LEN)

static uint8_t canary_data[CANARY_SIZE] RG_BSS;
static uint32_t canary_hash;
static int canary_ready;
static wchar_t can_path[RG_FULL_MAXW] RG_BSS;
static wchar_t can_nt[RG_FULL_MAXW] RG_BSS;
static char can_u8[RG_PATH_MAXU8] RG_BSS;
static char can_old_u8[RG_PATH_MAXU8] RG_BSS;
static uint8_t can_buf[8192] RG_BSS;

static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, v); put16(p + 2, v >> 16); }

static uint32_t crc32_bytes(const uint8_t *p, size_t n) {
  uint32_t c = 0xFFFFFFFFu;
  size_t i;
  int k;
  for (i = 0; i < n; i++) {
    c ^= p[i];
    for (k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
  }
  return c ^ 0xFFFFFFFFu;
}

static void canary_make(void) {
  static const char fname[CANARY_NAME_LEN] = { 'r','g','_','c','a','n','a','r','y','.','t','x','t' };
  uint32_t i;
  uint32_t crc;
  if (canary_ready) return;
  for (i = 0; i < CANARY_DATA_LEN; i++) {
    canary_data[30u + CANARY_NAME_LEN + i] = (uint8_t)((i * 31u + (i >> 8) + 0x5Au) & 0xFFu);
  }
  crc = crc32_bytes(canary_data + 30u + CANARY_NAME_LEN, CANARY_DATA_LEN);
  put32(canary_data, 0x04034B50u);
  put16(canary_data + 4, 20);
  put16(canary_data + 6, 0);
  put16(canary_data + 8, 0);
  put16(canary_data + 10, 0);
  put16(canary_data + 12, 0);
  put32(canary_data + 14, crc);
  put32(canary_data + 18, CANARY_DATA_LEN);
  put32(canary_data + 22, CANARY_DATA_LEN);
  put16(canary_data + 26, CANARY_NAME_LEN);
  put16(canary_data + 28, 0);
  memcpy(canary_data + 30, fname, CANARY_NAME_LEN);
  canary_hash = rg_fnv_bytes(canary_data, CANARY_SIZE);
  canary_ready = 1;
}

static int canary_build_path(rg_host *h, int idx) {
  rg_canary *c = &h->canaries[idx];
  return rg_w_join(can_path, RG_FULL_MAXW, h->roots[c->root].path, c->name);
}

static int sat_size(uint32_t hi, uint32_t lo) {
  if (hi) return 0xFFFFFFFFu;
  return lo;
}

static int canary_read_path(const wchar_t *path, uint32_t *hash, uint32_t *size) {
  WIN32_FILE_ATTRIBUTE_DATA fad;
  HANDLE f;
  DWORD got = 0;
  uint32_t hsh = 0;
  rg_nt_path(can_nt, RG_FULL_MAXW, path);
  if (!GetFileAttributesExW(can_nt, GetFileExInfoStandard, &fad)) return 0;
  *size = sat_size(fad.nFileSizeHigh, fad.nFileSizeLow);
  if (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { *hash = 0; return 1; }
  if (*size != CANARY_SIZE) { *hash = 0; return 1; }
  f = CreateFileW(can_nt, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                  NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  if (f == INVALID_HANDLE_VALUE) return -1;
  if (!ReadFile(f, can_buf, CANARY_SIZE, &got, NULL) || got != CANARY_SIZE) {
    CloseHandle(f);
    return -1;
  }
  CloseHandle(f);
  hsh = rg_fnv_bytes(can_buf, CANARY_SIZE);
  *hash = hsh;
  return 1;
}

static int canary_read(rg_host *h, int idx, uint32_t *hash, uint32_t *size) {
  if (!canary_build_path(h, idx)) return -1;
  return canary_read_path(can_path, hash, size);
}

void canary_place_root(rg_host *h, int root) {
  int slot;
  if (!h->cfg.canary || root < 0 || root >= h->nroots || !h->roots[root].active) return;
  canary_make();
  for (slot = 0; slot < 2; slot++) {
    int attempt;
    int idx = -1;
    int i;
    for (i = 0; i < h->ncanaries; i++) {
      if (h->canaries[i].root == root && h->canaries[i].slot == slot) { idx = i; break; }
    }
    if (idx < 0) {
      if (h->ncanaries >= RG_CANARY_MAX) return;
      idx = h->ncanaries++;
      memset(&h->canaries[idx], 0, sizeof h->canaries[idx]);
      h->canaries[idx].root = root;
      h->canaries[idx].slot = slot;
      h->canaries[idx].state = 2;
    }
    h->canaries[idx].placed = 0;
    for (attempt = 0; attempt < 16; attempt++) {
      HANDLE f;
      wchar_t name[80];
      int n = 0;
      if (slot == 0) {
        int k;
        for (k = 0; k <= attempt; k++) name[n++] = L'!';
        rg_w_copy(name + n, 80 - n, L"000_예산.xlsx");
      } else {
        int k;
        for (k = 0; k <= attempt; k++) name[n++] = L'힣';
        rg_w_copy(name + n, 80 - n, L"_보관.docx");
      }
      rg_w_copy(h->canaries[idx].name, 80, name);
      if (!canary_build_path(h, idx)) break;
      {
        uint32_t eh = 0, es = 0;
        int er = canary_read(h, idx, &eh, &es);
        if (er == 1 && eh == canary_hash && es == CANARY_SIZE) {
          h->canaries[idx].placed = 1;
          h->canaries[idx].state = 0;
          h->canaries[idx].hash = canary_hash;
          h->canaries[idx].size = CANARY_SIZE;
          break;
        }
        if (er != 0) continue; /* 이미 있는 파일은 덮어쓰지 않는다 */
      }
      rg_nt_path(can_nt, RG_FULL_MAXW, can_path);
      f = CreateFileW(can_nt, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
      if (f != INVALID_HANDLE_VALUE) {
        DWORD put = 0;
        BOOL ok = WriteFile(f, canary_data, CANARY_SIZE, &put, NULL);
        CloseHandle(f);
        if (ok && put == CANARY_SIZE) {
          h->canaries[idx].placed = 1;
          h->canaries[idx].state = 0;
          h->canaries[idx].hash = canary_hash;
          h->canaries[idx].size = CANARY_SIZE;
        } else {
          DeleteFileW(can_nt);
        }
        break;
      }
      if (GetLastError() != ERROR_FILE_EXISTS && GetLastError() != ERROR_ALREADY_EXISTS) break;
    }
  }
}

int canary_match_path(rg_host *h, int root, const wchar_t *path) {
  int i;
  for (i = 0; i < h->ncanaries; i++) {
    if (h->canaries[i].root != root || !h->canaries[i].placed) continue;
    if (!canary_build_path(h, i)) continue;
    if (rg_w_ieq(can_path, path)) return i;
  }
  return -1;
}

int canary_is_path(rg_host *h, int root, const wchar_t *path) {
  return canary_match_path(h, root, path) >= 0;
}

static void canary_emit(rg_host *h, int idx, int kind, int src, int bad, uint32_t size, uint32_t now) {
  rg_event e;
  uint8_t raw[RG_EVENT_SIZE];
  memset(&e, 0, sizeof e);
  e.t_ms = now;
  e.kind = (uint8_t)kind;
  e.src = (uint8_t)src;
  e.ent_head = RG_ENT_NONE;
  e.ent_max = RG_ENT_NONE;
  if (canary_build_path(h, idx)) {
    rg_path_to_u8(can_path, can_u8, RG_PATH_MAXU8);
    rg_event_set_path(&e, can_u8, NULL, rg_double_ext(can_u8));
  }
  e.flags |= RG_F_CANARY;
  if (bad) e.flags |= RG_F_CANARY_BAD;
  e.size = size;
  e.seq = (uint16_t)h->seq++;
  rg_event_put(raw, &e);
  eq_push(h, raw);
}

static void canary_emit_rename(rg_host *h, int idx, const wchar_t *new_path,
                                int bad, uint32_t size, uint32_t now) {
  rg_event e;
  uint8_t raw[RG_EVENT_SIZE];
  memset(&e, 0, sizeof e);
  e.t_ms = now;
  e.kind = RG_EV_RENAME;
  e.src = RG_SRC_RDCW;
  e.ent_head = RG_ENT_NONE;
  e.ent_max = RG_ENT_NONE;
  can_old_u8[0] = 0;
  if (canary_build_path(h, idx)) rg_path_to_u8(can_path, can_old_u8, RG_PATH_MAXU8);
  rg_path_to_u8(new_path ? new_path : can_path, can_u8, RG_PATH_MAXU8);
  rg_event_set_path(&e, can_u8, can_old_u8, rg_double_ext(can_u8));
  e.flags |= RG_F_CANARY;
  if (bad) e.flags |= RG_F_CANARY_BAD;
  e.size = size;
  e.seq = (uint16_t)h->seq++;
  rg_event_put(raw, &e);
  eq_push(h, raw);
}

void canary_on_event(rg_host *h, int root, int idx, int kind, const wchar_t *path, uint32_t now) {
  rg_canary *c;
  uint32_t hash = 0, size = 0;
  int r;
  (void)root;
  if (idx < 0 || idx >= h->ncanaries) return;
  c = &h->canaries[idx];
  if (kind == RG_EV_DELETE) {
    c->state = 2;
    canary_emit(h, idx, kind, RG_SRC_RDCW, 0, 0, now);
    return;
  }
  if (kind == RG_EV_RENAME) {
    int bad = 1;
    c->state = 2;
    if (path && canary_read_path(path, &hash, &size) == 1 && hash == c->hash) bad = 0;
    canary_emit_rename(h, idx, path, bad, size, now);
    return;
  }
  r = canary_read(h, idx, &hash, &size);
  if (r < 0) {
    canary_emit(h, idx, kind, RG_SRC_RDCW, 0, 0, now);
    return;
  }
  if (r == 0) {
    c->state = 2;
    canary_emit(h, idx, RG_EV_DELETE, RG_SRC_RDCW, 0, 0, now);
    return;
  }
  if (hash != c->hash) c->state = 1;
  else c->state = 0;
  canary_emit(h, idx, kind, RG_SRC_RDCW, c->state == 1, size, now);
}

void canary_root_closed(rg_host *h, int root) {
  int i;
  for (i = 0; i < h->ncanaries; i++) {
    if (h->canaries[i].root == root) {
      h->canaries[i].placed = 0;
      h->canaries[i].state = 2;
    }
  }
}

void canary_tick(rg_host *h, uint32_t now) {
  int budget = 4;
  if (!h->cfg.canary) return;
  if (!h->canary_check_active) {
    if ((int32_t)(now - h->canary_next_ms) < 0) return;
    h->canary_next_ms = now + 30000u;
    h->canary_check_active = 1;
    h->canary_check_idx = 0;
  }
  while (budget-- > 0 && h->canary_check_active) {
    rg_canary *c;
    uint32_t hash = 0, size = 0;
    int r;
    if (h->canary_check_idx >= h->ncanaries) { h->canary_check_active = 0; break; }
    c = &h->canaries[h->canary_check_idx];
    h->canary_check_idx++;
    if (!c->placed || !h->roots[c->root].active) continue;
    r = canary_read(h, h->canary_check_idx - 1, &hash, &size);
    if (r < 0) continue;
    if (r == 0) {
      if (c->state != 2) {
        c->state = 2;
        canary_emit(h, h->canary_check_idx - 1, RG_EV_DELETE, RG_SRC_SELF, 0, 0, now);
      }
      continue;
    }
    if (hash != c->hash) {
      if (c->state != 1) {
        c->state = 1;
        canary_emit(h, h->canary_check_idx - 1, RG_EV_MODIFY, RG_SRC_SELF, 1, size, now);
      }
    } else if (c->state != 0) {
      int kind = c->state == 2 ? RG_EV_CREATE : RG_EV_MODIFY;
      c->state = 0;
      canary_emit(h, h->canary_check_idx - 1, kind, RG_SRC_SELF, 0, size, now);
    }
  }
}

void canary_shutdown(rg_host *h) {
  int i;
  if (!h->cfg.canary) return;
  canary_make();
  for (i = 0; i < h->ncanaries; i++) {
    uint32_t hash = 0, size = 0;
    int r;
    if (!h->canaries[i].placed) continue;
    r = canary_read(h, i, &hash, &size);
    if (r == 1 && hash == h->canaries[i].hash && size == h->canaries[i].size) {
      if (canary_build_path(h, i)) {
        rg_nt_path(can_nt, RG_FULL_MAXW, can_path);
        DeleteFileW(can_nt);
      }
    }
    h->canaries[i].placed = 0;
  }
}