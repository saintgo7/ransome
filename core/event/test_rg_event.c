#include "rg_event.h"
#include <stdio.h>
#include <string.h>
static int bad;
#define CK(c) do { if (!(c)) { printf("FAIL %d: %s\n", __LINE__, #c); bad++; } } while (0)
int main(void) {
  rg_event e, g; uint8_t b[48]; rg_pathinfo p;
  static const struct { int id; const char *x; int doc, low; } T[] = {
#include "ext_cases.inc"
  };
  size_t i;
  CK(rg_hash_path("a", 1) == 0xE40C292Cu); CK(rg_hash_path("FooBar", 6) == 0xBF9CF968u);
  for (i = 0; i < sizeof T / sizeof T[0]; i++) { uint16_t id = rg_ext_lookup(T[i].x, strlen(T[i].x)); CK(id == T[i].id); CK(rg_ext_is_doc(id) == T[i].doc); CK(rg_ext_is_lowent(id) == T[i].low); }
  CK(rg_ext_lookup("DOCX", 4) == 2); CK(rg_ext_lookup("docxx", 5) == 0); CK(rg_ext_lookup("", 0) == 0); CK(!rg_ext_is_doc(0));
  memset(&e, 0, sizeof e); e.t_ms = 0xFFFFFFF0u; e.kind = RG_EV_RENAME; e.src = RG_SRC_SIM; e.size = 0xFFFFFFFFu; e.ent_head = RG_ENT_NONE; e.ent_max = 2048; e.pid = 7; e.aux = 100; e.seq = 65535;
  rg_event_set_path(&e, "C:/Docs/Report.HWP.locked", "C:\\docs\\report.hwp", 1);
  CK(e.flags == (RG_F_DOC | RG_F_DOUBLE_EXT)); CK(e.ext_id == 0 && e.ext2_id == 10 && e.ext_hash == rg_hash_path("locked", 6)); CK(e.stem_hash == rg_hash_path("report.hwp", 10)); CK(e.dir_hash == rg_hash_path("c:\\docs", 7));
  rg_event_put(b, &e); rg_event_get(b, &g); CK(g.t_ms == e.t_ms && g.seq == e.seq && g.size == e.size && g.stem_hash == e.stem_hash && g.flags == e.flags && g.ent_head == e.ent_head); CK(rg_event_check(b) == 0);
  b[44] = 1; CK(rg_event_check(b) == -5); b[44] = 0; b[4] = 13; CK(rg_event_check(b) == -1); b[4] = 1; b[7] = 0x80; CK(rg_event_check(b) == -3);
  rg_path_info("top.txt", &p); CK(p.dir_hash == 2166136261u && p.ext_id == 20 && p.inner_ext_id == 0);
  rg_path_info(".gitignore", &p); CK(p.ext_hash == 0 && p.stem_hash == p.name_hash); rg_path_info("a.", &p); CK(p.ext_hash == 0 && p.ext_id == 0); rg_path_info("d\\x\\", &p); CK(p.name_hash == rg_hash_path("x", 1));
  memset(&e, 0, sizeof e); e.kind = RG_EV_MODIFY; rg_event_set_path(&e, "a.txt", NULL, 0); CK(e.flags == (RG_F_DOC | RG_F_LOWENT));
  memset(&e, 0, sizeof e); e.kind = RG_EV_CREATE; rg_event_set_path(&e, "a.csv.x1", NULL, 1); CK(e.flags == (RG_F_DOC | RG_F_LOWENT | RG_F_DOUBLE_EXT) && e.ext2_id == 21);
  memset(&e, 0, sizeof e); e.kind = RG_EV_CREATE; rg_event_set_path(&e, "a.txt.enc", NULL, 0); CK(e.flags == (RG_F_DOC | RG_F_LOWENT) && rg_event_class_ext(&e) == 20);
  memset(&e, 0, sizeof e); e.kind = RG_EV_RENAME; rg_event_set_path(&e, "a.csv.locked", "a.csv", 0); CK(e.flags == (RG_F_DOC | RG_F_LOWENT) && e.ext2_id == 21);
  memset(&e, 0, sizeof e); e.kind = RG_EV_RENAME; rg_event_set_path(&e, "a.docx", "a.tmp", 0); CK(e.flags == 0 && e.ext_id == 2);
  printf("rg_event: %s\n", bad ? "FAIL" : "ok"); return bad != 0;
}
