#include "agent.h"
#include "rg_magic.h"

#define CANARY_SIZE 6144u
#define CANARY_PAT_END 6122u
#define CANARY_TAIL_AT 6122u

static uint8_t canary_data[CANARY_SIZE] RG_BSS;
static uint32_t canary_hash;
static int canary_ready;
static wchar_t can_path[RG_FULL_MAXW] RG_BSS;
static wchar_t can_nt[RG_FULL_MAXW] RG_BSS;
static wchar_t can_man[RG_FULL_MAXW] RG_BSS;
static char can_u8[32768] RG_BSS;
static char can_old_u8[32768] RG_BSS;
static uint8_t can_buf[CANARY_SIZE] RG_BSS;

static void canary_make(void) {
  uint32_t i;
  if (canary_ready) return;
  canary_data[0] = 0x50; canary_data[1] = 0x4B; canary_data[2] = 0x03; canary_data[3] = 0x04;
  for (i = 4; i < CANARY_PAT_END; i++) canary_data[i] = (uint8_t)((i * 31u + 7u) % 251u);
  canary_data[CANARY_TAIL_AT] = 0x50;
  canary_data[CANARY_TAIL_AT + 1] = 0x4B;
  canary_data[CANARY_TAIL_AT + 2] = 0x05;
  canary_data[CANARY_TAIL_AT + 3] = 0x06;
  for (i = CANARY_TAIL_AT + 4; i < CANARY_SIZE; i++) canary_data[i] = 0;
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

static int canary_managed(rg_host *h, int root) {
  rg_w_copy(can_man, RG_FULL_MAXW, h->roots[root].path);
  for (;;) {
    DWORD a;
    wchar_t *p;
    if (!rg_w_join(can_path, RG_FULL_MAXW, can_man, L".rg-sandbox")) return 0;
    rg_nt_path(can_nt, RG_FULL_MAXW, can_path);
    a = GetFileAttributesW(can_nt);
    if (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) return 1;
    if (can_man[0] && can_man[1] == L':' && can_man[2] == L'\\' && can_man[3] == 0) break;
    p = can_man + rg_w_len(can_man);
    while (p > can_man && p[-1] != L'\\' && p[-1] != L'/') p--;
    if (p <= can_man) break;
    if (p - can_man == 3 && can_man[1] == L':') *p = 0;
    else {
      if (p - can_man <= 2) break;
      p[-1] = 0;
    }
  }
  return 0;
}

void canary_place_root(rg_host *h, int root) {
  int slot;
  int managed;
  if (!h->cfg.canary || root < 0 || root >= h->nroots || !h->roots[root].active) return;
  canary_make();
  managed = canary_managed(h, root);
  for (slot = 0; slot < 2; slot++) {
    int attempt;
    int idx = -1;
    int i;
    for (i = 0; i < h->ncanaries; i++) {
      if (h->canaries[i].root == root && h->canaries[i].slot == slot) { idx = i; break; }
    }
    int old_owned = 0;
    wchar_t old_name[80];
    if (idx < 0) {
      if (h->ncanaries >= RG_CANARY_MAX) return;
      idx = h->ncanaries++;
      memset(&h->canaries[idx], 0, sizeof h->canaries[idx]);
      h->canaries[idx].root = root;
      h->canaries[idx].slot = slot;
      h->canaries[idx].state = 2;
    }
    old_owned = h->canaries[idx].owned;
    rg_w_copy(old_name, 80, h->canaries[idx].name);
    h->canaries[idx].placed = 0;
    h->canaries[idx].owned = 0;
    for (attempt = 0; attempt < 16; attempt++) {
      HANDLE f;
      wchar_t name[80];
      if (slot == 0) {
        if (attempt == 0) wsprintfW(name, L"!000_예산.xlsx");
        else wsprintfW(name, L"!000_예산_%d.xlsx", attempt + 1);
      } else {
        if (attempt == 0) wsprintfW(name, L"힣_보관.docx");
        else wsprintfW(name, L"힣_보관_%d.docx", attempt + 1);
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
          h->canaries[idx].owned = (old_owned && rg_w_ieq(old_name, name)) ? 1 : 0;
          break;
        }
        if (er != 0) continue; /* 다른 내용이 있는 파일은 덮어쓰지 않는다 */
      }
      if (managed) continue; /* 관리 목록이 있는 폴더에는 미끼를 새로 놓지 않는다 */
      rg_nt_path(can_nt, RG_FULL_MAXW, can_path);
      f = CreateFileW(can_nt, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
      if (f != INVALID_HANDLE_VALUE) {
        DWORD put = 0;
        BOOL ok = WriteFile(f, canary_data, CANARY_SIZE, &put, NULL);
        CloseHandle(f);
        if (ok && put == CANARY_SIZE) {
          h->canaries[idx].placed = 1;
          h->canaries[idx].owned = 1;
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
  can_u8[0] = 0;
  if (canary_build_path(h, idx)) {
    rg_path_to_u8(can_path, can_u8, RG_PATH_MAXU8);
    rg_event_set_path(&e, can_u8, NULL, rg_double_ext(can_u8));
  }
  e.flags |= RG_F_CANARY;
  if (bad) e.flags |= RG_F_CANARY_BAD;
  if (can_u8[0]) incident_track_path(h, can_u8, &e);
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
  incident_track_path(h, can_u8, &e);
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
    if (!h->canaries[i].placed || !h->canaries[i].owned) continue;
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