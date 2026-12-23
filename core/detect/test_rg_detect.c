#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rg_event.h"
#include "rg_feat.h"
#include "rg_score.h"

static int bad;

#define CK(c) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s\n", __LINE__, #c); \
        bad++; \
    } \
} while (0)

static rg_event mk(uint32_t t, uint8_t kind) {
  rg_event e;
  memset(&e, 0, sizeof(e));
  e.t_ms = t;
  e.kind = kind;
  e.src = RG_SRC_SIM;
  e.ent_head = RG_ENT_NONE;
  e.ent_max = RG_ENT_NONE;
  return e;
}

static void path(rg_event *e, const char *p, const char *old, int dbl) {
  rg_event_set_path(e, p, old, dbl);
}

static void push(rg_feat *f, rg_event *e) {
  uint8_t b[RG_EVENT_SIZE];
  rg_event_put(b, e);
  rg_feat_push(f, b);
}

static void vec(rg_feat *f, uint32_t now, int32_t out[RG_NFEAT]) {
  rg_feat_vector(f, now, out);
}

static uint32_t pc32(uint32_t x) {
  x = x - ((x >> 1) & 0x55555555u);
  x = (x & 0x33333333u) + ((x >> 2) & 0x33333333u);
  x = (x + (x >> 4)) & 0x0F0F0F0Fu;
  return (x * 0x01010101u) >> 24;
}

static uint32_t pc64(uint64_t x) {
  return pc32((uint32_t)x) + pc32((uint32_t)(x >> 32));
}

static uint32_t dirbit(const char *p) {
  return rg_hash_path(p, strlen(p)) & 63u;
}

/* ------------------------------------------------------------------ */

static void test_basic_counts(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;
  uint64_t dirs = 0;
  uint32_t exts = 0;

  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY); path(&e, "C:\\d1\\a.docx", NULL, 0); push(&f, &e);
  e = mk(2000, RG_EV_MODIFY); path(&e, "C:\\d2\\b.pdf", NULL, 0); push(&f, &e);
  e = mk(3000, RG_EV_MODIFY); path(&e, "C:\\d3\\c.txt", NULL, 0); push(&f, &e);
  dirs |= (uint64_t)1u << dirbit("c:\\d1");
  dirs |= (uint64_t)1u << dirbit("c:\\d2");
  dirs |= (uint64_t)1u << dirbit("c:\\d3");
  exts |= 1u << 2;   /* docx */
  exts |= 1u << 12;  /* pdf */
  exts |= 1u << 20;  /* txt */
  vec(&f, 3000, o);
  CK(o[0] == 3);
  CK(o[1] == 3);
  CK(o[5] == (int32_t)pc64(dirs));
  CK(o[6] == (int32_t)pc32(exts));
  CK(o[13] == 0);
  CK(o[17] == 0);

  /* CREATE·DELETE·RENAME·OVERFLOW */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE); path(&e, "C:\\d\\a.docx", NULL, 0); push(&f, &e);
  e = mk(1100, RG_EV_CREATE); path(&e, "C:\\d\\b.docx", NULL, 0); push(&f, &e);
  e = mk(1200, RG_EV_DELETE); path(&e, "C:\\d\\a.docx", NULL, 0); push(&f, &e);
  e = mk(1300, RG_EV_RENAME); path(&e, "C:\\d\\c.docx", "C:\\d\\b.docx", 0); push(&f, &e);
  e = mk(1400, RG_EV_OVERFLOW); push(&f, &e);
  vec(&f, 1400, o);
  CK(o[2] == 2);
  CK(o[3] == 1);
  CK(o[4] == 1);
  CK(o[7] == 1);

  /* EXCLUDED 는 세지 않는다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY); path(&e, "C:\\d\\a.docx", NULL, 0);
  e.flags |= RG_F_EXCLUDED;
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[0] == 0 && o[1] == 0 && o[5] == 0 && o[6] == 0);
}

static void test_bad_old(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  e.flags |= RG_F_PREEXIST | RG_F_MAGIC_BAD;
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[8] == 1 && o[9] == 1 && o[10] == 1 && o[11] == 1);

  /* 같은 파일은 조건별로 한 번만 */
  e = mk(1100, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  e.flags |= RG_F_PREEXIST | RG_F_MAGIC_BAD;
  push(&f, &e);
  vec(&f, 1100, o);
  CK(o[9] == 1);

  /* 다른 조건 종류는 따로 센다 */
  e = mk(1200, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  e.flags |= RG_F_PREEXIST | RG_F_TAIL_BAD;
  push(&f, &e);
  vec(&f, 1200, o);
  CK(o[9] == 1 && o[18] == 1);

  /* PREEXIST 아닌 MODIFY 는 바로 세지 않는다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  e.flags |= RG_F_MAGIC_BAD;
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[9] == 0);
}

static void test_bad_new_pairs(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  /* 새 파일 먼저, DELETE 나중 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  e.flags |= RG_F_MAGIC_BAD;
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[9] == 0);
  e = mk(2000, RG_EV_DELETE);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[8] == 1 && o[9] == 1 && o[10] == 1 && o[11] == 1);
  CK(o[22] == 1);

  /* DELETE 먼저, 새 파일 나중 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_DELETE);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  e = mk(2000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  e.flags |= RG_F_MAGIC_BAD;
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[9] == 1);
  CK(o[22] == 1);

  /* 짝이 없으면 세지 않는다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  e.flags |= RG_F_MAGIC_BAD;
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[9] == 0 && o[22] == 0);
  CK(o[2] == 1);

  /* EXCLUDED 새 파일은 세지 않는다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  e.flags |= RG_F_MAGIC_BAD | RG_F_EXCLUDED;
  push(&f, &e);
  e = mk(2000, RG_EV_DELETE);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[9] == 0 && o[22] == 0);
}

static void test_bad_resample(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  /* 새 파일의 조건을 PREEXIST 아닌 MODIFY 가 바꾼다 (나쁨 -> 좋음) */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  e.flags |= RG_F_MAGIC_BAD;
  push(&f, &e);
  e = mk(1500, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  e.flags |= RG_F_MAGIC_OK;
  push(&f, &e);
  e = mk(2000, RG_EV_DELETE);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[9] == 0);

  /* 좋음 -> 나쁨 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  push(&f, &e);
  e = mk(1500, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  e.flags |= RG_F_MAGIC_BAD;
  push(&f, &e);
  e = mk(2000, RG_EV_DELETE);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[9] == 1);
}

static void test_bad_rename(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  /* 헌 파일 RENAME 은 바로 센다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_RENAME);
  path(&e, "C:\\d\\a.docx.locked", "C:\\d\\a.docx", 1);
  e.flags |= RG_F_PREEXIST | RG_F_MAGIC_BAD;
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[9] == 1);

  /* PREEXIST 아닌 RENAME 은 새 파일 사건. 옛 이름 DELETE 와 짝 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_RENAME);
  path(&e, "C:\\d\\a.docx.locked", "C:\\d\\a.docx", 1);
  e.flags |= RG_F_MAGIC_BAD;
  push(&f, &e);
  e = mk(2000, RG_EV_DELETE);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[9] == 1);
  CK(o[22] == 1);
}

static void test_hient(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.txt", NULL, 0);
  e.flags |= RG_F_PREEXIST | RG_F_SAMPLED;
  e.ent_max = 1663;
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[12] == 0 && o[39] == 0);

  e = mk(2000, RG_EV_MODIFY);
  path(&e, "C:\\d\\b.txt", NULL, 0);
  e.flags |= RG_F_PREEXIST | RG_F_SAMPLED;
  e.ent_max = 1664;
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[12] == 1 && o[39] == 1);

  /* bmp 는 1920 부터 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.bmp", NULL, 0);
  e.flags |= RG_F_PREEXIST | RG_F_SAMPLED;
  e.ent_max = 1919;
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[12] == 0);
  e = mk(2000, RG_EV_MODIFY);
  path(&e, "C:\\d\\b.bmp", NULL, 0);
  e.flags |= RG_F_PREEXIST | RG_F_SAMPLED;
  e.ent_max = 1920;
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[12] == 1);

  /* LOWENT 가 아니면 세지 않는다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  e.flags |= RG_F_PREEXIST | RG_F_SAMPLED;
  e.ent_max = 2048;
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[12] == 0);
}

static void test_sampled_preexist_ent(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.txt", NULL, 0);
  e.flags |= RG_F_SAMPLED;
  e.ent_head = 512;
  push(&f, &e);
  e = mk(2000, RG_EV_MODIFY);
  path(&e, "C:\\d\\b.txt", NULL, 0);
  e.flags |= RG_F_SAMPLED;
  e.ent_head = 1024;
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[13] == 2);
  CK(o[17] == 768);

  /* mm_permille, preexist_permille */
  e = mk(3000, RG_EV_MODIFY);
  path(&e, "C:\\d\\c.txt", NULL, 0);
  e.flags |= RG_F_SAMPLED | RG_F_PREEXIST | RG_F_MAGIC_BAD;
  e.ent_head = 2048;
  e.ent_max = 0;
  push(&f, &e);
  vec(&f, 3000, o);
  CK(o[9] == 1);
  CK(o[13] == 3);
  CK(o[14] == 333);
  CK(o[15] == 1);
  CK(o[16] == 333);
  CK(o[17] == 1194);
}

static void test_name_features(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  /* dblext_60: CREATE·RENAME 만 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.txt.docx", NULL, 1);
  push(&f, &e);
  e = mk(1100, RG_EV_RENAME);
  path(&e, "C:\\d\\b.txt.docx", "C:\\d\\b.txt", 1);
  push(&f, &e);
  e = mk(1200, RG_EV_MODIFY);
  path(&e, "C:\\d\\c.txt.docx", NULL, 1);
  push(&f, &e);
  e = mk(1300, RG_EV_CREATE);
  path(&e, "C:\\d\\d.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 1300, o);
  CK(o[19] == 2);
  /* 저장하는 동안 생기는 .tmp 는 세지 않고, 이름을 .tmp 로 바꾸는 것은 센다 */
  e = mk(1400, RG_EV_CREATE);
  path(&e, "C:\\d\\e.docx.TMP", NULL, 0);
  push(&f, &e);
  vec(&f, 1400, o);
  CK(o[19] == 2 && o[20] == 0);
  e = mk(1500, RG_EV_RENAME);
  path(&e, "C:\\d\\g.docx.tmp", "C:\\d\\g.docx", 0);
  push(&f, &e);
  vec(&f, 1500, o);
  CK(o[19] == 2 && o[20] == 1);

  /* newext_top_60: ext_hash mod 16 칸의 최댓값 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.zzz", NULL, 0);
  e.ext_hash = 0x11;
  push(&f, &e);
  e = mk(1100, RG_EV_CREATE);
  path(&e, "C:\\d\\b.zzz", NULL, 0);
  e.ext_hash = 0x21;
  push(&f, &e);
  e = mk(1200, RG_EV_CREATE);
  path(&e, "C:\\d\\c.zzz", NULL, 0);
  e.ext_hash = 0x32;
  push(&f, &e);
  e = mk(1300, RG_EV_CREATE);
  path(&e, "C:\\d\\d.docx", NULL, 0);
  e.ext_hash = 0x44;
  push(&f, &e);
  e = mk(1400, RG_EV_CREATE);
  path(&e, "C:\\d\\e.zzz", NULL, 0);
  e.ext_hash = 0;
  push(&f, &e);
  vec(&f, 1400, o);
  CK(o[20] == 2);

  /* ren_doc2unk_60 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_RENAME);
  path(&e, "C:\\d\\a.zzz", "C:\\d\\a.docx", 0);
  push(&f, &e);
  e = mk(1100, RG_EV_RENAME);
  path(&e, "C:\\d\\b.zzz", "C:\\d\\b.yyy", 0);
  push(&f, &e);
  vec(&f, 1100, o);
  CK(o[21] == 1);
}

static void test_cdpair(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  /* 새 파일 stem = DELETE name */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  push(&f, &e);
  e = mk(2000, RG_EV_DELETE);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[22] == 1);

  /* name 끼리만 같으면 cdpair 는 세지 않는다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  push(&f, &e);
  e = mk(2000, RG_EV_DELETE);
  path(&e, "C:\\d\\a.docx.locked", NULL, 0);
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[22] == 0);

  /* DOUBLE_EXT 이고 ext_id 가 0 이 아니어도 센다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.txt.docx", NULL, 1);
  push(&f, &e);
  e = mk(2000, RG_EV_DELETE);
  path(&e, "C:\\d\\a.txt", NULL, 0);
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[22] == 1);

  /* D 가 아닌 DELETE 는 짝이 아니다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  path(&e, "C:\\d\\a.xyz", NULL, 0);
  push(&f, &e);
  e = mk(2000, RG_EV_DELETE);
  path(&e, "C:\\d\\a.xyz", NULL, 0);
  e.flags &= (uint16_t)~RG_F_DOC;
  push(&f, &e);
  vec(&f, 2000, o);
  CK(o[22] == 0);
}

/* 초당 700개를 복사 후 삭제. DELETE 는 바로, CREATE 는 500ms 뒤에 온다 */
static void test_fast_pairs(void) {
  static rg_feat f;
  int32_t v[RG_NFEAT];
  char a[64], b[64];
  uint32_t i;
  rg_event e;
  rg_feat_init(&f);
  for (i = 0; i < 1000u; i++) {
    sprintf(a, "C:\\d\\r%u.docx", (unsigned)i);
    e = mk(1000u + i * 10u / 7u, RG_EV_DELETE);
    path(&e, a, NULL, 0);
    e.flags |= RG_F_PREEXIST;
    push(&f, &e);
    if (i < 350u) continue;
    sprintf(b, "C:\\d\\r%u.docx.locked", (unsigned)(i - 350u));
    e = mk(1000u + i * 10u / 7u, RG_EV_CREATE);
    path(&e, b, NULL, 1);
    e.flags |= RG_F_SAMPLED | RG_F_MAGIC_BAD;
    e.ent_head = e.ent_max = 2040;
    push(&f, &e);
  }
  vec(&f, 2500u, v);
  CK(v[22] == 650); /* 짝이 되는 650개를 하나도 놓치지 않는다 */
}

static void test_canary_note(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  e.flags = RG_F_CANARY | RG_F_CANARY_BAD;
  push(&f, &e);
  e = mk(1100, RG_EV_RENAME);
  e.flags = RG_F_CANARY;
  push(&f, &e);
  e = mk(1200, RG_EV_MODIFY);
  e.flags = RG_F_CANARY;
  push(&f, &e);
  e = mk(1300, RG_EV_DELETE);
  e.flags = RG_F_CANARY;
  push(&f, &e);
  vec(&f, 1300, o);
  CK(o[23] == 2);
  CK(o[24] == 1);

  /* note_max_60 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  e.flags = RG_F_SMALLTEXT;
  e.aux = 50;
  push(&f, &e);
  e = mk(1100, RG_EV_MODIFY);
  e.flags = RG_F_SMALLTEXT;
  e.aux = 80;
  push(&f, &e);
  e = mk(1200, RG_EV_CREATE);
  e.aux = 100;
  push(&f, &e);
  e = mk(1300, RG_EV_CREATE);
  e.flags = RG_F_SMALLTEXT;
  e.aux = 150;
  push(&f, &e);
  vec(&f, 1300, o);
  CK(o[25] == 100);

  /* note_dirs_600 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  e.flags = RG_F_SMALLTEXT;
  e.aux = 40;
  e.name_hash = 0xAAAA;
  e.dir_hash = 1;
  push(&f, &e);
  e = mk(2000, RG_EV_CREATE);
  e.flags = RG_F_SMALLTEXT;
  e.aux = 40;
  e.name_hash = 0xAAAA;
  e.dir_hash = 2;
  push(&f, &e);
  e = mk(3000, RG_EV_CREATE);
  e.flags = RG_F_SMALLTEXT;
  e.aux = 40;
  e.name_hash = 0xBBBB;
  e.dir_hash = 3;
  push(&f, &e);
  e = mk(4000, RG_EV_CREATE);
  e.flags = RG_F_SMALLTEXT;
  e.aux = 40;
  e.name_hash = 0xAAAA;
  e.dir_hash = 4;
  push(&f, &e);
  vec(&f, 4000, o);
  CK(o[26] == 3);

  /* 600초가 지나면 칸을 비운다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  e.flags = RG_F_SMALLTEXT;
  e.aux = 40;
  e.name_hash = 0xAAAA;
  e.dir_hash = 1;
  push(&f, &e);
  vec(&f, 600999, o);
  CK(o[26] == 1);
  vec(&f, 601000, o);
  CK(o[26] == 0);
}

static void test_proc_ctx_misc(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  rg_feat_init(&f);
  e = mk(1000, RG_EV_CMD_INHIBIT);
  e.aux = 1;
  push(&f, &e);
  e = mk(1100, RG_EV_PROC_START);
  push(&f, &e);
  e = mk(1200, RG_EV_PROC_START);
  e.aux = RG_AUX_SCRIPT_HOST;
  push(&f, &e);
  e = mk(1300, RG_EV_PROC_START);
  e.aux = RG_AUX_LLM_RUNTIME;
  push(&f, &e);
  e = mk(1400, RG_EV_NET_LLM);
  e.aux = 443;
  push(&f, &e);
  e = mk(1500, RG_EV_SELF_TAMPER);
  push(&f, &e);
  vec(&f, 1500, o);
  CK(o[27] == 1);
  CK(o[28] == 3);
  CK(o[29] == 1);
  CK(o[30] == 2);
  CK(o[38] == 1);

  /* ctx 기본값과 설정값 */
  rg_feat_init(&f);
  vec(&f, 0, o);
  CK(o[31] == 0 && o[32] == 86400 && o[33] == 0 && o[36] == 0 && o[37] == 0);
  rg_feat_set_ctx(&f, 500, 300, 5, 63, 1);
  vec(&f, 0, o);
  CK(o[31] == 500 && o[32] == 300 && o[33] == 5 && o[36] == 63 && o[37] == 1);
  rg_feat_set_ctx(&f, -5, 999999, 99, 999, 99);
  vec(&f, 0, o);
  CK(o[31] == 0 && o[32] == 86400 && o[33] == 6 && o[36] == 127 && o[37] == 1);

  /* mod_kb_60 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  e.size = 2048;
  push(&f, &e);
  e = mk(1100, RG_EV_MODIFY);
  path(&e, "C:\\d\\b.docx", NULL, 0);
  e.size = 1023;
  push(&f, &e);
  e = mk(1200, RG_EV_MODIFY);
  path(&e, "C:\\d\\c.docx", NULL, 0);
  e.size = 1536;
  push(&f, &e);
  vec(&f, 1200, o);
  CK(o[34] == 3);

  /* ack_age_s */
  rg_feat_init(&f);
  vec(&f, 0, o);
  CK(o[35] == 86400);
  e = mk(1000, RG_EV_USER_ACK);
  push(&f, &e);
  vec(&f, 11000, o);
  CK(o[35] == 10);
  vec(&f, 1000u + 86400000u, o);
  CK(o[35] == 86400);
}

static void test_window_expiry(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  /* W10: 9초까지는 있고 10초에는 없다 */
  rg_feat_init(&f);
  e = mk(5000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 14000, o);
  CK(o[0] == 1 && o[1] == 1);
  vec(&f, 15000, o);
  CK(o[0] == 0 && o[1] == 1);

  /* W60: 59초까지는 있고 60초에는 없다 */
  vec(&f, 64000, o);
  CK(o[1] == 1);
  vec(&f, 65000, o);
  CK(o[1] == 0);

  /* W600: 9칸까지는 있고 10칸에는 없다 */
  rg_feat_init(&f);
  e = mk(5000, RG_EV_CMD_INHIBIT);
  push(&f, &e);
  vec(&f, 545000, o);
  CK(o[27] == 1);
  vec(&f, 605000, o);
  CK(o[27] == 0);

  /* D24: 23칸까지는 있고 24칸에는 없다 */
  rg_feat_init(&f);
  e = mk(5000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  e.flags |= RG_F_PREEXIST | RG_F_MAGIC_BAD;
  push(&f, &e);
  vec(&f, 5000u + 23u * 3600000u, o);
  CK(o[11] == 1);
  vec(&f, 5000u + 24u * 3600000u, o);
  CK(o[11] == 0);
}

static void test_late_and_jumps(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  /* 1ms·5000ms 늦은 사건은 과거 칸에 센다 */
  rg_feat_init(&f);
  e = mk(10000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  e = mk(9999, RG_EV_MODIFY);
  path(&e, "C:\\d\\b.docx", NULL, 0);
  push(&f, &e);
  e = mk(5000, RG_EV_MODIFY);
  path(&e, "C:\\d\\c.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 10000, o);
  CK(o[0] == 3);
  CK(o[1] == 3);

  /* 5001ms 늦으면 전체 초기화. 그 사건은 새 첫 칸에 센다 */
  e = mk(4999, RG_EV_MODIFY);
  path(&e, "C:\\d\\d.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 4999, o);
  CK(o[0] == 1 && o[1] == 1);

  /* 59초 전진: W60 에는 남고 W10 에서는 빠진다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 60000, o);
  CK(o[0] == 0 && o[1] == 1);

  /* 61초 전진: 모두 비운다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 62000, o);
  CK(o[0] == 0 && o[1] == 0);

  /* 25시간 전진: D24 까지 모두 비운다 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_SELF_TAMPER);
  push(&f, &e);
  vec(&f, 1000u + 25u * 3600000u, o);
  CK(o[38] == 0);
  e = mk(1000u + 25u * 3600000u, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 1000u + 25u * 3600000u, o);
  CK(o[1] == 1);

  /* 2^31ms 앞: 전체 초기화 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  e.flags |= RG_F_PREEXIST | RG_F_MAGIC_BAD;
  push(&f, &e);
  e = mk(1000u + 0x80000000u, RG_EV_MODIFY);
  path(&e, "C:\\d\\b.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 1000u + 0x80000000u, o);
  CK(o[9] == 0);
  CK(o[1] == 1);
}

static void test_late_windows(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  /* W10: 5000ms 늦은 사건은 9초까지 남고 10초에 빠진다 */
  rg_feat_init(&f);
  e = mk(10000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  e = mk(5000, RG_EV_MODIFY);
  path(&e, "C:\\d\\b.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 14000, o);
  CK(o[0] == 2 && o[1] == 2);
  vec(&f, 15000, o);
  CK(o[0] == 1 && o[1] == 2);

  /* W600: 첫 칸보다 이른 늦은 사건도 칸 규칙대로 빠진다 */
  rg_feat_init(&f);
  e = mk(10000, RG_EV_CMD_INHIBIT);
  push(&f, &e);
  e = mk(5000, RG_EV_CMD_INHIBIT);
  push(&f, &e);
  vec(&f, 10000, o);
  CK(o[27] == 2);
  vec(&f, 540000, o);
  CK(o[27] == 2);
  vec(&f, 550000, o);
  CK(o[27] == 1);
  vec(&f, 610000, o);
  CK(o[27] == 0);

  /* vector 가 5000ms 넘게 이르면 전체 초기화 */
  rg_feat_init(&f);
  e = mk(10000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 0, o);
  CK(o[1] == 0);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\b.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[1] == 1);
}

static void test_wrap(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;

  rg_feat_init(&f);
  e = mk(0xFFFFFF00u, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  e = mk(0x00000100u, RG_EV_CREATE);
  path(&e, "C:\\d\\b.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 0x00000100u, o);
  CK(o[1] == 1);
  CK(o[2] == 1);

  /* 되감김을 걸친 짝 */
  rg_feat_init(&f);
  e = mk(0xFFFFFF00u, RG_EV_CREATE);
  path(&e, "C:\\d\\a.docx.locked", NULL, 1);
  push(&f, &e);
  e = mk(0x00000100u, RG_EV_DELETE);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  push(&f, &e);
  vec(&f, 0x00000100u, o);
  CK(o[22] == 1);
}

static void test_saturation(void) {
  rg_feat f;
  int32_t o[RG_NFEAT];
  rg_event e;
  uint32_t i;

  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  for (i = 0; i < 70000u; i++) push(&f, &e);
  vec(&f, 1000, o);
  CK(o[1] == 65535);

  /* mm: 서로 다른 열쇠로 상한까지 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  e.flags = RG_F_PREEXIST | RG_F_MAGIC_BAD;
  e.ext_id = 2;
  for (i = 0; i < 70000u; i++) {
    e.name_hash = i + 1u;
    e.stem_hash = i + 1u;
    push(&f, &e);
  }
  vec(&f, 1000, o);
  CK(o[9] == 65535);

  /* mod_kb_60 상한 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.docx", NULL, 0);
  e.size = 0xFFFFFFFFu;
  for (i = 0; i < 600u; i++) push(&f, &e);
  vec(&f, 1000, o);
  CK(o[34] == 2147483647);

  /* newext_top_60 상한 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_CREATE);
  e.ext_id = 0;
  e.ext_hash = 0x11;
  for (i = 0; i < 70000u; i++) push(&f, &e);
  vec(&f, 1000, o);
  CK(o[20] == 65535);

  /* ent_head_avg_60 상한 */
  rg_feat_init(&f);
  e = mk(1000, RG_EV_MODIFY);
  path(&e, "C:\\d\\a.txt", NULL, 0);
  e.flags |= RG_F_SAMPLED;
  e.ent_head = 2048;
  e.ent_max = 0;
  push(&f, &e);
  vec(&f, 1000, o);
  CK(o[17] == 2048);
}

/* ----------------------------- 점수 ----------------------------- */

static void feat_zero(int32_t *f) {
  memset(f, 0, sizeof(int32_t) * RG_NFEAT);
  f[35] = 86400;
}

static void step(rg_score *s, uint32_t now, const int32_t *f, int have_model,
                 int32_t q16, rg_verdict *v) {
  rg_score_step(s, now, f, have_model, q16, v);
}

/* 4판 규칙(스크립트 10점에 조건 없음)으로 계산한 날것 단계 */
static int32_t old_rule_level(const int32_t *f, const rg_verdict *v) {
  int32_t f7 = 0, total = v->total - v->fam[6];
  if ((f[33] == 4 || f[33] == 5 || f[33] == 6) && f[32] < 600 && f[31] >= 256) f7 = 15;
  if (f[29] >= 1 && f[1] >= 30 && f7 < 10) f7 = 10;
  total += f7;
  if (total >= 100 && v->strong >= 2) return 3;
  if (total >= 60 && v->strong >= 1) return 2;
  if (total >= 25 || f[38] >= 1) return 1;
  return 0;
}

/* 가족 점수 격자 전체(663,552개)에서 새 규칙을 4판 규칙과 견준다:
   단계는 절대 높아지지 않고, 4판이 2단계 이상이면 똑같고, 달라지는 것은 strong 0 인 것뿐 */
static void put_max(int32_t *f, const int32_t *kv, int n) {
  int i;
  for (i = 0; i + 1 < n; i += 2)
    if (kv[i] >= 0 && f[kv[i]] < kv[i + 1]) f[kv[i]] = kv[i + 1];
}

static void test_score_f7_grid(void) {
  /* 가족마다 (특징 번호, 값) 두 쌍. -1 은 빈칸. ransome-ops/measure-5/r5-prototype/cmp.py 와 같은 격자 */
  static const int32_t f1[9][4] = {{-1,0,-1,0},{9,1,-1,0},{18,5,-1,0},{11,3,-1,0},{9,3,-1,0},{10,5,-1,0},{12,8,-1,0},{9,8,-1,0},{11,10,-1,0}};
  static const int32_t f2[4][4] = {{-1,0,-1,0},{24,1,-1,0},{23,1,-1,0},{23,2,-1,0}};
  static const int32_t f3[4][4] = {{-1,0,-1,0},{26,3,-1,0},{25,70,-1,0},{25,70,26,3}};
  static const int32_t f4[4][4] = {{-1,0,-1,0},{15,5,19,5},{21,5,-1,0},{15,5,19,20}};
  static const int32_t f6[3][4] = {{-1,0,-1,0},{7,1,15,10},{5,3,16,500}};
  static const int32_t mods[3] = {0, 29, 30};
  static const int32_t acks[2] = {86400, 1799};
  static const int32_t q16s[4][2] = {{0, 0}, {1, 0}, {1, 90852}, {1, 192967}};
  rg_score s;
  rg_verdict v;
  int32_t f[RG_NFEAT];
  int a, b, c, d, e, g, m, sc, su, ak, ta, mo;
  long n = 0, diff = 0, wrong = 0;
  for (a = 0; a < 9; a++) for (b = 0; b < 4; b++) for (c = 0; c < 4; c++) for (d = 0; d < 4; d++)
  for (e = 0; e < 2; e++) for (g = 0; g < 3; g++) for (m = 0; m < 3; m++) for (sc = 0; sc < 2; sc++)
  for (su = 0; su < 2; su++) for (ak = 0; ak < 2; ak++) for (ta = 0; ta < 2; ta++) for (mo = 0; mo < 4; mo++) {
    int32_t lo;
    feat_zero(f);
    f[32] = 86400;
    put_max(f, f1[a], 4); put_max(f, f2[b], 4); put_max(f, f3[c], 4); put_max(f, f4[d], 4); put_max(f, f6[g], 4);
    if (e) f[27] = 1;
    if (su) { f[33] = 4; f[32] = 599; f[31] = 256; } /* cmp.py 는 f[32] 를 max 로 합쳐 이 줄이 듣지 않았다. 여기서는 실제로 켠다 */
    f[1] = mods[m]; f[29] = sc; f[35] = acks[ak]; f[38] = ta;
    rg_score_init(&s);
    step(&s, 0, f, q16s[mo][0], q16s[mo][1], &v);
    lo = old_rule_level(f, &v);
    n++;
    if (v.level > lo) wrong++;
    if (v.level != lo) { diff++; if (v.strong != 0 || lo != 1 || v.level != 0) wrong++; }
  }
  CK(n == 663552);
  CK(wrong == 0);
  CK(diff > 0);
}

static void test_score_families(void) {
  rg_score s;
  rg_verdict v;
  int32_t f[RG_NFEAT];

  rg_score_init(&s);
  feat_zero(f);

  /* F1 */
  f[9] = 1; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 15);
  f[9] = 2; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 15);
  f[9] = 3; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 35);
  f[9] = 7; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 35);
  f[9] = 8; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 50);
  feat_zero(f);
  f[10] = 4; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 0);
  f[10] = 5; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 40);
  feat_zero(f);
  f[11] = 2; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 0);
  f[11] = 3; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 30);
  f[11] = 9; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 30);
  f[11] = 10; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 60);
  feat_zero(f);
  f[12] = 2; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 0);
  f[12] = 3; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 30);
  f[12] = 8; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 45);
  feat_zero(f);
  f[39] = 3; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 30);
  f[39] = 10; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 60);
  feat_zero(f);
  f[18] = 4; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 0);
  f[18] = 5; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 25);
  f[9] = 8; f[11] = 10; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 60);

  /* F2 */
  feat_zero(f);
  f[23] = 1; step(&s, 0, f, 0, 0, &v); CK(v.fam[1] == 45);
  f[23] = 2; step(&s, 0, f, 0, 0, &v); CK(v.fam[1] == 55);
  feat_zero(f);
  f[24] = 1; step(&s, 0, f, 0, 0, &v); CK(v.fam[1] == 10);
  f[23] = 1; step(&s, 0, f, 0, 0, &v); CK(v.fam[1] == 55);
  f[23] = 2; step(&s, 0, f, 0, 0, &v); CK(v.fam[1] == 55);

  /* F3 */
  feat_zero(f);
  f[25] = 70; step(&s, 0, f, 0, 0, &v); CK(v.fam[2] == 30);
  f[25] = 69; f[26] = 3; step(&s, 0, f, 0, 0, &v); CK(v.fam[2] == 25);
  f[25] = 70; f[26] = 3; step(&s, 0, f, 0, 0, &v); CK(v.fam[2] == 50);
  f[25] = 69; f[26] = 2; step(&s, 0, f, 0, 0, &v); CK(v.fam[2] == 0);

  /* F4 */
  feat_zero(f);
  f[19] = 20; f[15] = 4; step(&s, 0, f, 0, 0, &v); CK(v.fam[3] == 0);
  f[15] = 5;
  f[19] = 4; step(&s, 0, f, 0, 0, &v); CK(v.fam[3] == 0);
  f[19] = 5; step(&s, 0, f, 0, 0, &v); CK(v.fam[3] == 25);
  f[19] = 19; step(&s, 0, f, 0, 0, &v); CK(v.fam[3] == 25);
  f[19] = 20; step(&s, 0, f, 0, 0, &v); CK(v.fam[3] == 40);
  feat_zero(f);
  f[20] = 20; step(&s, 0, f, 0, 0, &v); CK(v.fam[3] == 0);
  f[15] = 5;
  f[20] = 5; step(&s, 0, f, 0, 0, &v); CK(v.fam[3] == 25);
  f[20] = 20; step(&s, 0, f, 0, 0, &v); CK(v.fam[3] == 40);
  feat_zero(f);
  f[21] = 5; step(&s, 0, f, 0, 0, &v); CK(v.fam[3] == 30);
  feat_zero(f);
  f[22] = 5; step(&s, 0, f, 0, 0, &v); CK(v.fam[3] == 30);

  /* F5 */
  feat_zero(f);
  f[27] = 1; step(&s, 0, f, 0, 0, &v); CK(v.fam[4] == 40);

  /* F6: ack 억제와 두 갈래 */
  feat_zero(f);
  f[1] = 30; f[5] = 3; f[16] = 500; f[35] = 1799;
  step(&s, 0, f, 0, 0, &v); CK(v.fam[5] == 0);
  f[35] = 1800;
  step(&s, 0, f, 0, 0, &v); CK(v.fam[5] == 20);
  f[1] = 29; step(&s, 0, f, 0, 0, &v); CK(v.fam[5] == 0);
  f[1] = 30; f[5] = 2; step(&s, 0, f, 0, 0, &v); CK(v.fam[5] == 0);
  f[5] = 3; f[16] = 499; step(&s, 0, f, 0, 0, &v); CK(v.fam[5] == 0);
  feat_zero(f);
  f[7] = 1; f[15] = 10; step(&s, 0, f, 0, 0, &v); CK(v.fam[5] == 10);
  f[7] = 0; step(&s, 0, f, 0, 0, &v); CK(v.fam[5] == 0);
  f[7] = 1; f[15] = 9; step(&s, 0, f, 0, 0, &v); CK(v.fam[5] == 0);
  f[15] = 10; f[1] = 30; f[5] = 3; f[16] = 500;
  step(&s, 0, f, 0, 0, &v); CK(v.fam[5] == 20);

  /* F7 */
  feat_zero(f);
  f[33] = 4; f[32] = 599; f[31] = 256;
  step(&s, 0, f, 0, 0, &v); CK(v.fam[6] == 15);
  f[33] = 3; step(&s, 0, f, 0, 0, &v); CK(v.fam[6] == 0);
  f[33] = 5; f[32] = 600; step(&s, 0, f, 0, 0, &v); CK(v.fam[6] == 0);
  f[32] = 599; f[31] = 255; step(&s, 0, f, 0, 0, &v); CK(v.fam[6] == 0);
  f[31] = 256; f[33] = 6; step(&s, 0, f, 0, 0, &v); CK(v.fam[6] == 15);
  /* 스크립트 10점은 주요 흔적(F1~F5 가운데 25점 이상)이 있을 때만(5판). 단계는 600초 유지되므로 볼 때마다 새 상태 */
  feat_zero(f);
  f[29] = 1; f[1] = 30;
  rg_score_init(&s); step(&s, 0, f, 0, 0, &v); CK(v.fam[6] == 0 && v.total == 0 && v.level == 0);
  f[18] = 5; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 25 && v.fam[6] == 10);
  f[18] = 0; f[9] = 1; step(&s, 0, f, 0, 0, &v); CK(v.fam[0] == 15 && v.fam[6] == 0);
  f[9] = 0; f[24] = 1; step(&s, 0, f, 0, 0, &v); CK(v.fam[1] == 10 && v.fam[6] == 0);
  f[24] = 0; f[23] = 1; step(&s, 0, f, 0, 0, &v); CK(v.fam[1] == 45 && v.fam[6] == 10);
  f[23] = 0; f[18] = 5; f[1] = 29; step(&s, 0, f, 0, 0, &v); CK(v.fam[6] == 0);
  f[29] = 0; f[1] = 30; step(&s, 0, f, 0, 0, &v); CK(v.fam[6] == 0);
  feat_zero(f); /* 실제 Windows 의 잘못된 작은 창 질문 */
  f[1] = 30; f[5] = 3; f[16] = 500; f[29] = 1;
  rg_score_init(&s); step(&s, 0, f, 0, 0, &v);
  CK(v.fam[0] == 0 && v.fam[1] == 0 && v.fam[2] == 0 && v.fam[3] == 0 && v.fam[4] == 0 && v.fam[5] == 20 && v.fam[6] == 0);
  CK(v.total == 20 && v.level == 0);
  feat_zero(f); /* 경고·위험은 그대로 */
  f[9] = 8; f[29] = 1; f[1] = 30;
  rg_score_init(&s); step(&s, 0, f, 0, 0, &v); CK(v.total == 60 && v.strong == 1 && v.level == 2);
  f[15] = 5; f[19] = 20;
  rg_score_init(&s); step(&s, 0, f, 0, 0, &v); CK(v.total == 100 && v.strong == 2 && v.level == 3);

  /* F8 */
  feat_zero(f);
  f[30] = 1; step(&s, 0, f, 0, 0, &v); CK(v.fam[7] == 5);

  /* F9 */
  feat_zero(f);
  step(&s, 0, f, 0, 200000, &v); CK(v.fam[8] == 0);
  step(&s, 0, f, 1, 200000, &v); CK(v.fam[8] == 30);
  f[35] = 1799; step(&s, 0, f, 1, 200000, &v); CK(v.fam[8] == 0);
  f[35] = 1800;
  step(&s, 0, f, 1, -1, &v); CK(v.fam[8] == 0);
  step(&s, 0, f, 1, 0, &v); CK(v.fam[8] == 10);
  step(&s, 0, f, 1, 90851, &v); CK(v.fam[8] == 10);
  step(&s, 0, f, 1, 90852, &v); CK(v.fam[8] == 20);
  step(&s, 0, f, 1, 192966, &v); CK(v.fam[8] == 20);
  step(&s, 0, f, 1, 192967, &v); CK(v.fam[8] == 30);
}

static void test_score_levels(void) {
  rg_score s;
  rg_verdict v;
  int32_t f[RG_NFEAT];

  rg_score_init(&s);
  feat_zero(f);

  /* 20 -> 0, 25 -> 1 (점수는 5 단위라 24 는 만들 수 없다) */
  rg_score_init(&s);
  f[9] = 1; f[7] = 1; f[15] = 10; /* 15 + 10 = 25 */
  step(&s, 1000, f, 0, 0, &v);
  CK(v.total == 25 && v.strong == 0 && v.level == 1);
  rg_score_init(&s);
  feat_zero(f);
  f[9] = 1; f[30] = 1; /* 15. F8 은 합계에 넣지 않는다 */
  step(&s, 1000, f, 0, 0, &v);
  CK(v.total == 15 && v.fam[7] == 5 && v.level == 0);

  /* 55 -> 1, 60 -> 2 */
  rg_score_init(&s);
  feat_zero(f);
  f[23] = 2; f[30] = 1; /* F2 55. 로컬 AI 가 있어도 경고로 올리지 않는다 */
  step(&s, 1000, f, 0, 0, &v);
  CK(v.total == 55 && v.strong == 1 && v.level == 1);
  rg_score_init(&s);
  feat_zero(f);
  f[9] = 8; f[7] = 1; f[15] = 10; /* 50 + 10 = 60 */
  step(&s, 1000, f, 0, 0, &v);
  CK(v.total == 60 && v.strong == 1 && v.level == 2);

  /* total 이 커도 strong 이 1 이면 2 */
  rg_score_init(&s);
  feat_zero(f);
  f[11] = 10;             /* F1 60 */
  f[1] = 30; f[5] = 3; f[16] = 500; /* F6 20 */
  f[33] = 4; f[32] = 599; f[31] = 256; /* F7 15 */
  f[30] = 1;              /* F8 5 */
  step(&s, 1000, f, 0, 0, &v);
  CK(v.total == 95 && v.strong == 1 && v.level == 2);

  /* total 95 strong 2 -> 2, total 100 strong 2 -> 3 */
  rg_score_init(&s);
  feat_zero(f);
  f[11] = 10;             /* F1 60 */
  f[21] = 5;              /* F4 30 */
  f[30] = 1;              /* F8 은 빼고 90 */
  step(&s, 1000, f, 0, 0, &v);
  CK(v.total == 90 && v.strong == 2 && v.level == 2);
  rg_score_init(&s);
  feat_zero(f);
  f[11] = 10;             /* F1 60 */
  f[15] = 5; f[19] = 20;  /* F4 40 */
  step(&s, 1000, f, 0, 0, &v);
  CK(v.total == 100 && v.strong == 2 && v.level == 3);

  /* tamper 만으로 주의 */
  rg_score_init(&s);
  feat_zero(f);
  f[38] = 1;
  step(&s, 1000, f, 0, 0, &v);
  CK(v.total == 0 && v.level == 1);
}

static void test_score_hold_clear(void) {
  rg_score s;
  rg_verdict v;
  int32_t f[RG_NFEAT];
  int32_t z[RG_NFEAT];

  feat_zero(z);

  /* 2단계 유지: 600초까지 */
  rg_score_init(&s);
  feat_zero(f);
  f[9] = 8; f[7] = 1; f[15] = 10; /* raw 2 */
  step(&s, 1000, f, 0, 0, &v);
  CK(v.level == 2);
  step(&s, 600999, z, 0, 0, &v);
  CK(v.level == 2);
  step(&s, 601000, z, 0, 0, &v);
  CK(v.level == 2);
  step(&s, 601001, z, 0, 0, &v);
  CK(v.level == 0);

  /* 3단계는 clear 까지 */
  rg_score_init(&s);
  feat_zero(f);
  f[11] = 10; f[15] = 5; f[19] = 20; /* raw 3 */
  step(&s, 1000, f, 0, 0, &v);
  CK(v.level == 3);
  step(&s, 2000000, z, 0, 0, &v);
  CK(v.level == 3);
  CK(v.total == 0 && v.strong == 0 && v.fam[0] == 0);
  rg_score_clear(&s);
  step(&s, 2000000, z, 0, 0, &v);
  CK(v.level == 0);

  /* 되감김을 걸친 유지 */
  rg_score_init(&s);
  feat_zero(f);
  f[9] = 8; f[7] = 1; f[15] = 10; /* raw 2 */
  step(&s, 0xFFFFFF00u, f, 0, 0, &v);
  CK(v.level == 2);
  step(&s, 0x00000100u, z, 0, 0, &v);
  CK(v.level == 2);
  step(&s, 0x00000100u + (600000u - 512u), z, 0, 0, &v);
  CK(v.level == 2);
  step(&s, 0x00000100u + (600000u - 512u) + 1u, z, 0, 0, &v);
  CK(v.level == 0);
}

int main(void) {
  test_basic_counts();
  test_bad_old();
  test_bad_new_pairs();
  test_bad_resample();
  test_bad_rename();
  test_hient();
  test_sampled_preexist_ent();
  test_name_features();
  test_cdpair();
  test_fast_pairs();
  test_canary_note();
  test_proc_ctx_misc();
  test_window_expiry();
  test_late_and_jumps();
  test_late_windows();
  test_wrap();
  test_saturation();
  test_score_families();
  test_score_f7_grid();
  test_score_levels();
  test_score_hold_clear();
  printf("rg_detect: %s\n", bad ? "FAIL" : "ok");
  return bad != 0;
}