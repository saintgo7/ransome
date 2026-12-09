#include "rg_event.h"

static void p16(uint8_t *b, uint32_t v) { b[0] = (uint8_t)(v & 0xFFu); b[1] = (uint8_t)((v >> 8) & 0xFFu); }
static void p32(uint8_t *b, uint32_t v) { p16(b, v); p16(b + 2, v >> 16); }
static uint16_t g16(const uint8_t *b) { return (uint16_t)((uint32_t)b[0] | ((uint32_t)b[1] << 8)); }
static uint32_t g32(const uint8_t *b) { return (uint32_t)g16(b) | ((uint32_t)g16(b + 2) << 16); }

void rg_event_put(uint8_t o[RG_EVENT_SIZE], const rg_event *e) {
  p32(o, e->t_ms); o[4] = e->kind; o[5] = e->src; p16(o + 6, e->flags);
  p32(o + 8, e->dir_hash); p32(o + 12, e->name_hash); p32(o + 16, e->stem_hash); p32(o + 20, e->ext_hash);
  p16(o + 24, e->ext_id); p16(o + 26, e->ext2_id); p32(o + 28, e->size);
  p16(o + 32, e->ent_head); p16(o + 34, e->ent_max); p32(o + 36, e->pid);
  p16(o + 40, e->aux); p16(o + 42, e->seq); p32(o + 44, 0);
}

void rg_event_get(const uint8_t i[RG_EVENT_SIZE], rg_event *e) {
  e->t_ms = g32(i); e->kind = i[4]; e->src = i[5]; e->flags = g16(i + 6);
  e->dir_hash = g32(i + 8); e->name_hash = g32(i + 12); e->stem_hash = g32(i + 16); e->ext_hash = g32(i + 20);
  e->ext_id = g16(i + 24); e->ext2_id = g16(i + 26); e->size = g32(i + 28);
  e->ent_head = g16(i + 32); e->ent_max = g16(i + 34); e->pid = g32(i + 36);
  e->aux = g16(i + 40); e->seq = g16(i + 42);
}

static int ent_ok(uint16_t v) { return v <= 2048u || v == RG_ENT_NONE; }

int rg_event_check(const uint8_t i[RG_EVENT_SIZE]) {
  rg_event e;
  rg_event_get(i, &e);
  if (e.kind < RG_EV_CREATE || e.kind > RG_EV_TICK) return -1;
  if (e.src < RG_SRC_RDCW || e.src > RG_SRC_SIM) return -2;
  if ((e.flags & 0xE000u) != 0u || (e.flags & (RG_F_MAGIC_BAD | RG_F_MAGIC_OK)) == (RG_F_MAGIC_BAD | RG_F_MAGIC_OK)) return -3;
  if (!ent_ok(e.ent_head) || !ent_ok(e.ent_max)) return -4;
  if (g32(i + 44) != 0u) return -5;
  return 0;
}

static uint8_t norm(char c) {
  if (c >= 'A' && c <= 'Z') return (uint8_t)(c - 'A' + 'a');
  if (c == '/') return (uint8_t)'\\';
  return (uint8_t)c;
}

uint32_t rg_hash_path(const char *p, size_t n) {
  uint32_t h = 2166136261u;
  size_t i;
  for (i = 0; i < n; i++) h = (h ^ norm(p[i])) * 16777619u;
  return h;
}

static const char EXT[][6] = {
#include "rg_ext_table.inc"
};
#define EXT_N (sizeof EXT / sizeof EXT[0])

uint16_t rg_ext_lookup(const char *s, size_t n) {
  size_t i, k;
  if (n == 0 || n > 5) return 0;
  for (i = 0; i < EXT_N; i++) {
    for (k = 0; k < n && norm(s[k]) == (uint8_t)EXT[i][k]; k++) { }
    if (k == n && EXT[i][k] == '\0') return (uint16_t)(i + 1);
  }
  return 0;
}

int rg_ext_is_doc(uint16_t id) { return id >= 1 && id <= EXT_N && id != 6 && id != 11 && !(id >= 27 && id <= 29); }
int rg_ext_is_lowent(uint16_t id) { return id >= 20 && id <= 30; }

void rg_path_info(const char *p, rg_pathinfo *o) {
  size_t n = 0, base = 0, dot = 0, dot2 = 0, i;
  while (p[n] != '\0') n++;
  while (n > 0 && (p[n - 1] == '\\' || p[n - 1] == '/')) n--;
  for (i = 0; i < n; i++) if (p[i] == '\\' || p[i] == '/') base = i + 1;
  for (i = base + 1; i < n; i++) if (p[i] == '.') { dot2 = dot; dot = i; }
  o->dir_hash = rg_hash_path(p, base > 0 ? base - 1 : 0);
  o->name_hash = rg_hash_path(p + base, n - base);
  o->stem_hash = dot ? rg_hash_path(p + base, dot - base) : o->name_hash;
  o->ext_hash = (dot && dot + 1 < n) ? rg_hash_path(p + dot + 1, n - dot - 1) : 0;
  o->ext_id = (dot && dot + 1 < n) ? rg_ext_lookup(p + dot + 1, n - dot - 1) : 0;
  o->inner_ext_id = dot2 ? rg_ext_lookup(p + dot2 + 1, dot - dot2 - 1) : 0;
}

uint16_t rg_event_class_ext(const rg_event *e) {
  if (e->kind == RG_EV_RENAME) return e->ext2_id;
  return e->ext_id != 0 ? e->ext_id : e->ext2_id;
}

void rg_event_set_path(rg_event *e, const char *path, const char *old_path, int double_ext) {
  rg_pathinfo a, b;
  uint16_t cls;
  rg_path_info(path, &a);
  e->dir_hash = a.dir_hash; e->name_hash = a.name_hash; e->stem_hash = a.stem_hash; e->ext_hash = a.ext_hash;
  e->ext_id = a.ext_id; e->ext2_id = a.inner_ext_id;
  if (e->kind == RG_EV_RENAME && old_path != NULL) { rg_path_info(old_path, &b); e->ext2_id = b.ext_id; }
  cls = rg_event_class_ext(e);
  e->flags = (uint16_t)(e->flags & ~(uint32_t)(RG_F_DOC | RG_F_LOWENT | RG_F_DOUBLE_EXT));
  if (double_ext) e->flags = (uint16_t)(e->flags | RG_F_DOUBLE_EXT);
  if (rg_ext_is_doc(cls)) e->flags = (uint16_t)(e->flags | RG_F_DOC);
  if (rg_ext_is_lowent(cls)) e->flags = (uint16_t)(e->flags | RG_F_LOWENT);
}
