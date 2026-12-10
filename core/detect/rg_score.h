#ifndef RG_SCORE_H
#define RG_SCORE_H
/* 점수와 단계. 계약: contracts/C2b-score.md */
#include <stdint.h>
#include "rg_feat.h"

typedef struct {
  int32_t fam[9];
  int32_t total;
  int32_t strong;
  int32_t level;
} rg_verdict;

typedef struct {
  int64_t now;          /* now_ms 차분 누적 */
  uint32_t head_raw;
  int64_t last[4];      /* 날것 단계별 마지막 계산 시각 */
  uint8_t have[4];
  uint8_t started;
  uint8_t latch3;       /* 3 은 rg_score_clear 까지 유지 */
} rg_score;

void rg_score_init(rg_score *s);
void rg_score_step(rg_score *s, uint32_t now_ms, const int32_t feat[RG_NFEAT],
                   int have_model, int32_t model_q16, rg_verdict *out);
void rg_score_clear(rg_score *s);
#endif