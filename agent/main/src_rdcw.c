#include "agent.h"
#include <stddef.h>

#define RG_RDCW_BUF 65536u

static wchar_t rdcw_full[RG_FULL_MAXW] RG_BSS;
static wchar_t rdcw_nt[RG_FULL_MAXW] RG_BSS;
static wchar_t rdcw_rel[RG_FULL_MAXW] RG_BSS;
static wchar_t rdcw_norm[RG_FULL_MAXW] RG_BSS;
static char rdcw_u8[32768] RG_BSS;


static void normalize_root(wchar_t *dst, const wchar_t *src) {
  wchar_t *tmp = rdcw_rel;
  int n;
  const wchar_t *use = src;
  if (!(src[0] == L'\\' || src[0] == L'/' || (src[0] && src[1] == L':'))) {
    DWORD got = GetFullPathNameW(src, RG_FULL_MAXW, tmp, NULL);
    if (got && got < RG_FULL_MAXW) use = tmp;
  }
  n = 0;
  while (use[n] && n < RG_FULL_MAXW - 1) {
    wchar_t c = use[n];
    if (c == L'/') c = L'\\';
    dst[n++] = c;
  }
  while (n > 1 && (dst[n - 1] == L'\\' || dst[n - 1] == L'/')) {
    if (n == 3 && dst[1] == L':') break;
    if (n >= 3 && dst[n - 2] == L':') break;
    n--;
  }
  dst[n] = 0;
}

static void root_volume_info(rg_root *r) {
  wchar_t plain[MAX_PATH];
  wchar_t drv[32];
  wchar_t fs[32];
  UINT type;
  rg_plain_path(plain, MAX_PATH, r->path);
  drv[0] = 0;
  if (plain[0] && plain[1] == L':') {
    drv[0] = plain[0]; drv[1] = L':'; drv[2] = L'\\'; drv[3] = 0;
  } else if (plain[0] == L'\\' && plain[1] == L'\\') {
    int n = 0, seps = 0;
    while (plain[n] && n < 30) {
      drv[n] = plain[n];
      if (plain[n] == L'\\') { seps++; if (seps == 4) { n++; break; } }
      n++;
    }
    if (n == 0 || drv[n - 1] != L'\\') { if (n < 31) drv[n++] = L'\\'; }
    drv[n] = 0;
  }
  type = GetDriveTypeW(drv[0] ? drv : NULL);
  r->removable = type == DRIVE_REMOVABLE;
  r->remote = type == DRIVE_REMOTE || (plain[0] == L'\\' && plain[1] == L'\\');
  r->fat = 0;
  fs[0] = 0;
  if (GetVolumeInformationW(drv[0] ? drv : plain, NULL, 0, NULL, NULL, NULL, fs, 32)) {
    if ((fs[0] == L'F' || fs[0] == L'f') && (fs[1] == L'A' || fs[1] == L'a') &&
        (fs[2] == L'T' || fs[2] == L't')) r->fat = 1;
  }
}

int rd_open_root(rg_host *h, int idx, const wchar_t *path) {
  rg_root *r = &h->roots[idx];
  wchar_t *norm = rdcw_norm;
  DWORD attrs;
  if (path == NULL || !path[0]) return -1;
  if (r->path && path == r->path) {
    rg_w_copy(norm, RG_FULL_MAXW, r->path);
  } else {
    normalize_root(norm, path);
    if (!norm[0]) return -1;
    if (r->path) { VirtualFree(r->path, 0, MEM_RELEASE); r->path = NULL; }
    {
      int n = rg_w_len(norm);
      r->path = (wchar_t *)VirtualAlloc(NULL, (size_t)(n + 1) * sizeof(wchar_t), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
      if (!r->path) return -1;
      memcpy(r->path, norm, (size_t)(n + 1) * sizeof(wchar_t));
      r->path_len = (uint32_t)n;
    }
  }
  r->active = 0;
  r->ren_valid = 0;
  r->ren_skip_new = 0;
  r->ren_dir = 0;
  r->ren_canary = -1;
  rg_nt_path(rdcw_nt, RG_FULL_MAXW, r->path);
  attrs = GetFileAttributesW(rdcw_nt);
  if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) return -1;
  r->dir = CreateFileW(rdcw_nt, FILE_LIST_DIRECTORY,
                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                       NULL, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
  if (r->dir == INVALID_HANDLE_VALUE) { r->dir = NULL; return -1; }
  r->ev = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (!r->ev) { CloseHandle(r->dir); r->dir = NULL; return -1; }
  /* 뿌리를 여는 만큼만 메모리를 쓴다. 다시 열 때는 전에 쓰던 것을 쓴다 */
  if (!r->buf) r->buf = (uint8_t *)VirtualAlloc(NULL, RG_RDCW_BUF, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (!r->buf) {
    CloseHandle(r->ev); CloseHandle(r->dir);
    r->ev = NULL; r->dir = NULL;
    return -1;
  }
  r->active = 1;
  r->retry_at = 0;
  r->check_at = rg_tick();
  r->exempt_exclude = cfg_path_excluded(h, -1, r->path);
  root_volume_info(r);
  h->handle_count += 2;
  return 0;
}

void rd_watch_start(rg_host *h, int idx) {
  rg_root *r = &h->roots[idx];
  DWORD dummy = 0;
  if (!r->active) return;
  memset(&r->ov, 0, sizeof r->ov);
  r->ov.hEvent = r->ev;
  ResetEvent(r->ev);
  if (!ReadDirectoryChangesW(r->dir, r->buf, RG_RDCW_BUF, TRUE,
                             FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                             FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE |
                             FILE_NOTIFY_CHANGE_CREATION,
                             &dummy, &r->ov, NULL)) {
    rd_close_root(h, idx, 1);
  }
}

void rd_close_root(rg_host *h, int idx, int retry) {
  rg_root *r = &h->roots[idx];
  if (r->dir) {
    CancelIo(r->dir);
    CloseHandle(r->dir);
    r->dir = NULL;
    if (h->handle_count) h->handle_count--;
  }
  if (r->ev) {
    CloseHandle(r->ev);
    r->ev = NULL;
    if (h->handle_count) h->handle_count--;
  }
  r->active = 0;
  r->ren_valid = 0;
  r->ren_skip_new = 0;
  r->ren_dir = 0;
  r->retry_at = retry ? rg_tick_after(rg_tick(), 30000u) : 0;
  if (retry) canary_root_closed(h, idx);
}

static void flush_old(rg_host *h, int idx, uint32_t now) {
  rg_root *r = &h->roots[idx];
  if (!r->ren_valid) return;
  if (r->ren_canary >= 0) canary_on_event(h, idx, r->ren_canary, RG_EV_DELETE, NULL, now);
  else if (!r->ren_dir && r->ren_len) emit_delete(h, idx, r->ren_old, RG_SRC_RDCW, now);
  r->ren_valid = 0;
  r->ren_dir = 0;
  r->ren_canary = -1;
  r->ren_len = 0;
}

static int path_is_dir(rg_host *h, const wchar_t *full) {
  DWORD a;
  (void)h;
  rg_nt_path(rdcw_nt, RG_FULL_MAXW, full);
  a = GetFileAttributesW(rdcw_nt);
  if (a == INVALID_FILE_ATTRIBUTES) return -1;
  return (a & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
}

static void handle_file(rg_host *h, int idx, int kind, const wchar_t *full, uint32_t now) {
  int ci = canary_match_path(h, idx, full);
  if (ci >= 0) {
    canary_on_event(h, idx, ci, kind, full, now);
    return;
  }
  if (kind == RG_EV_DELETE) {
    if (scan_dir_known(h, full)) return;
    rg_path_to_u8(full, rdcw_u8, RG_PATH_MAXU8);
    emit_delete(h, idx, rdcw_u8, RG_SRC_RDCW, now);
    return;
  }
  {
    int d = path_is_dir(h, full);
    if (d == 1) { scan_dir_remember(h, full); return; }
    if (d < 0 && scan_dir_known(h, full)) return;
  }
  rg_path_to_u8(full, rdcw_u8, RG_PATH_MAXU8);
  sampler_submit(h, idx, rdcw_u8, kind, RG_SRC_RDCW, now);
}

static void handle_old(rg_host *h, int idx, const wchar_t *full, uint32_t now) {
  rg_root *r = &h->roots[idx];
  int ci;
  flush_old(h, idx, now);
  r->ren_skip_new = 0;
  ci = canary_match_path(h, idx, full);
  if (ci >= 0) {
    r->ren_valid = 1;
    r->ren_dir = 0;
    r->ren_canary = ci;
    r->ren_len = 0;
    r->ren_ms = now;
    return;
  }
  if (scan_dir_known(h, full)) {
    r->ren_valid = 1;
    r->ren_dir = 1;
    r->ren_canary = -1;
    r->ren_len = 0;
    r->ren_ms = now;
    return;
  }
  rg_path_to_u8(full, rdcw_u8, RG_PATH_MAXU8);
  if (strlen(rdcw_u8) >= RG_PENDING_PATH) {
    emit_delete(h, idx, rdcw_u8, RG_SRC_RDCW, now);
    r->ren_skip_new = 1;
    r->ren_canary = -1;
    r->ren_ms = now;
    return;
  }
  memcpy(r->ren_old, rdcw_u8, strlen(rdcw_u8) + 1);
  r->ren_len = (uint16_t)strlen(rdcw_u8);
  r->ren_valid = 1;
  r->ren_dir = 0;
  r->ren_canary = -1;
  r->ren_ms = now;
}

static void handle_new(rg_host *h, int idx, const wchar_t *full, uint32_t now) {
  rg_root *r = &h->roots[idx];
  if (r->ren_skip_new) {
    r->ren_skip_new = 0;
    handle_file(h, idx, RG_EV_CREATE, full, now);
    return;
  }
  if (!r->ren_valid) {
    handle_file(h, idx, RG_EV_CREATE, full, now);
    return;
  }
  if (path_is_dir(h, full) == 1) {
    scan_dir_remember(h, full);
    r->ren_valid = 0;
    r->ren_dir = 0;
    r->ren_canary = -1;
    r->ren_len = 0;
    return;
  }
  if (r->ren_dir) {
    scan_dir_remember(h, full);
    r->ren_valid = 0;
    r->ren_dir = 0;
    r->ren_canary = -1;
    return;
  }
  if (r->ren_canary >= 0) {
    canary_on_event(h, idx, r->ren_canary, RG_EV_RENAME, full, now);
    r->ren_valid = 0;
    r->ren_dir = 0;
    r->ren_canary = -1;
    r->ren_len = 0;
    return;
  }
  rg_path_to_u8(full, rdcw_u8, RG_PATH_MAXU8);
  sampler_rename_flush(h, idx, r->ren_old, rdcw_u8, now);
  emit_rename(h, idx, r->ren_old, rdcw_u8, now);
  {
    int ci = canary_match_path(h, idx, full);
    if (ci >= 0) canary_on_event(h, idx, ci, RG_EV_RENAME, full, now);
  }
  r->ren_valid = 0;
  r->ren_dir = 0;
  r->ren_canary = -1;
  r->ren_len = 0;
}

static void process_notify(rg_host *h, int idx, uint32_t action, const wchar_t *rel, uint32_t now) {
  rg_root *r = &h->roots[idx];
  if (!rel[0]) return;
  if (!rg_w_join(rdcw_full, RG_FULL_MAXW, r->path, rel)) return;
  if (action != FILE_ACTION_RENAMED_OLD_NAME && action != FILE_ACTION_RENAMED_NEW_NAME) {
    if (r->ren_valid) flush_old(h, idx, now);
    r->ren_skip_new = 0;
  }
  switch (action) {
    case FILE_ACTION_ADDED: handle_file(h, idx, RG_EV_CREATE, rdcw_full, now); break;
    case FILE_ACTION_REMOVED: handle_file(h, idx, RG_EV_DELETE, rdcw_full, now); break;
    case FILE_ACTION_MODIFIED: handle_file(h, idx, RG_EV_MODIFY, rdcw_full, now); break;
    case FILE_ACTION_RENAMED_OLD_NAME: handle_old(h, idx, rdcw_full, now); break;
    case FILE_ACTION_RENAMED_NEW_NAME: handle_new(h, idx, rdcw_full, now); break;
    default: break;
  }
}

void rd_service(rg_host *h, int idx) {
  rg_root *r = &h->roots[idx];
  DWORD bytes = 0;
  uint32_t now;
  if (!r->active) return;
  now = rg_tick();
  if (!GetOverlappedResult(r->dir, &r->ov, &bytes, FALSE)) {
    rd_close_root(h, idx, 1); /* 저장 장치가 빠지는 중이면 취소로 오기도 한다. 30초 뒤 다시 연다 */
    return;
  }
  if (bytes == 0) {
    emit_overflow(h, now);
    scan_queue_overflow(h, idx);
    rd_watch_start(h, idx);
    return;
  }
  if (bytes > RG_RDCW_BUF) bytes = RG_RDCW_BUF;
  {
    DWORD off = 0;
    while (off < bytes) {
      FILE_NOTIFY_INFORMATION *fni = (FILE_NOTIFY_INFORMATION *)(r->buf + off);
      DWORD need = (DWORD)offsetof(FILE_NOTIFY_INFORMATION, FileName);
      DWORD nchars;
      if (off + need > bytes) break;
      nchars = fni->FileNameLength / 2u;
      if (off + need + fni->FileNameLength > bytes) break;
      if (nchars >= RG_FULL_MAXW) nchars = RG_FULL_MAXW - 1;
      memcpy(rdcw_rel, fni->FileName, (size_t)nchars * sizeof(wchar_t));
      rdcw_rel[nchars] = 0;
      process_notify(h, idx, fni->Action, rdcw_rel, now);
      if (fni->NextEntryOffset == 0) break;
      if (fni->NextEntryOffset < need) break;
      off += fni->NextEntryOffset;
    }
  }
  if (r->active) rd_watch_start(h, idx);
}

void rd_tick(rg_host *h, uint32_t now) {
  int i;
  for (i = 0; i < h->nroots; i++) {
    rg_root *r = &h->roots[i];
    if (r->active && rg_tick_due(now, r->check_at)) {
      DWORD a;
      r->check_at = rg_tick_after(now, 1000u);
      rg_nt_path(rdcw_nt, RG_FULL_MAXW, r->path);
      a = GetFileAttributesW(rdcw_nt);
      if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_DIRECTORY)) {
        rd_close_root(h, i, 1);
      }
    }
    if (!r->active && r->path && r->retry_at && rg_tick_due(now, r->retry_at)) {
      if (rd_open_root(h, i, r->path) == 0) {
        canary_place_root(h, i);
        rd_watch_start(h, i);
        scan_queue_overflow(h, i);
      } else {
        r->retry_at = rg_tick_after(now, 30000u);
      }
    }
    if (r->ren_valid && rg_tick_passed(now, r->ren_ms, 250u)) flush_old(h, i, now);
    if (r->ren_skip_new && rg_tick_passed(now, r->ren_ms, 250u)) r->ren_skip_new = 0;
  }
}

int rd_active_count(rg_host *h) {
  int i, n = 0;
  for (i = 0; i < h->nroots; i++) if (h->roots[i].active) n++;
  return n;
}