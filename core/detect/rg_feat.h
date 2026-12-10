#ifndef RG_FEAT_H
#define RG_FEAT_H
/* 특징 벡터 RGF1. 계약: contracts/C2-features.md */
#include <stdint.h>

#define RG_NFEAT 40

#define RG_FEAT_SEC_N 60u
#define RG_FEAT_W600_N 10u
#define RG_FEAT_D24_N 24u
#define RG_FEAT_NEWEXT_N 16u
#define RG_FEAT_RING_N 64u
/* 새 파일과 DELETE 를 짝짓는 고리. DELETE 는 바로, CREATE 는 300~1000ms 뒤에 오므로 64칸은 초당 213개를 넘으면 짝이 되기 전에 밀려난다 */
#define RG_FEAT_PAIR_N 512u
#define RG_FEAT_NOTE_N 4u

/* 1초 칸 하나. 칸 번호는 첫 호출부터의 경과 ms / 1000 */
typedef struct {
  uint32_t mod_doc;
  uint32_t create;
  uint32_t delete_;
  uint32_t rename;
  uint32_t overflow;
  uint64_t dirs;      /* dir_hash mod 64 비트 */
  uint32_t exts;      /* 분류 확장자 mod 32 비트 */
  uint32_t mm;
  uint32_t hient;
  uint32_t sampled;
  uint64_t ent_sum;
  uint32_t preexist;
  uint32_t mdr;       /* MODIFY·DELETE·RENAME·D·U 전체 */
  uint32_t tail;
  uint32_t dblext;
  uint32_t newext[RG_FEAT_NEWEXT_N];
  uint32_t ren_unk;
  uint32_t cdpair;
  uint8_t note_max;
  uint32_t proc_new;
  uint32_t script_host;
  uint32_t mod_kb;
} rg_feat_sec;

/* 60000ms 칸 하나 */
typedef struct {
  uint32_t mm;
  uint32_t canary_hit;
  uint32_t canary_del;
  uint32_t inhibit;
  uint32_t llm;
  uint32_t tamper;
} rg_feat_w600;

/* 3600000ms 칸 하나 */
typedef struct {
  uint32_t mm;
  uint32_t hient;
} rg_feat_d24;

/* 새 파일 고리 칸. t 는 첫 호출부터의 논리 ms */
typedef struct {
  uint32_t dir_hash;
  uint32_t name_hash;
  uint32_t stem_hash;
  uint32_t file_key;
  int64_t t;
  uint16_t ext_id;
  uint8_t cond;       /* 1 MAGIC_BAD, 2 고엔트로피, 4 TAIL_BAD */
  uint8_t u;
  uint8_t dbl_ext;
  uint8_t paired_bad;
  uint8_t paired_cd;
  uint8_t valid;
} rg_feat_nf;

/* DELETE 고리 칸. D·U 만 넣는다 */
typedef struct {
  uint32_t dir_hash;
  uint32_t name_hash;
  int64_t t;
  uint8_t paired_bad;
  uint8_t paired_cd;
  uint8_t valid;
} rg_feat_del;

typedef struct {
  uint32_t dir_hash;
  uint32_t key;
  uint8_t valid;
} rg_feat_key;

/* 협박문 폴더 칸 */
typedef struct {
  uint32_t name_hash;
  uint64_t dirs;
  int64_t last;
  uint8_t valid;
} rg_feat_note;

typedef struct {
  uint32_t head_raw;  /* 가장 늦은 원시 시각 */
  uint64_t now_ms;    /* 첫 호출부터의 논리 ms */
  uint8_t started;

  rg_feat_sec sec[RG_FEAT_SEC_N];
  rg_feat_w600 w600[RG_FEAT_W600_N];
  rg_feat_d24 d24[RG_FEAT_D24_N];

  rg_feat_nf nf[RG_FEAT_PAIR_N];
  uint16_t nf_head;
  rg_feat_del del[RG_FEAT_PAIR_N];
  uint16_t del_head;
  rg_feat_key dedupe[3][RG_FEAT_RING_N];
  uint8_t dedupe_head[3];

  rg_feat_note note[RG_FEAT_NOTE_N];

  int64_t last_ack;
  uint8_t have_ack;

  int32_t wr_kbps;
  int32_t age_s;
  int32_t loc;
  int32_t src_caps;
  int32_t elevated;
} rg_feat;

void rg_feat_init(rg_feat *f);
void rg_feat_push(rg_feat *f, const uint8_t ev[48]);
void rg_feat_set_ctx(rg_feat *f, int32_t wr_kbps, int32_t age_s, int32_t loc, int32_t src_caps, int32_t elevated);
void rg_feat_vector(rg_feat *f, uint32_t now_ms, int32_t out[RG_NFEAT]);
#endif