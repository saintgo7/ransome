#ifndef RG_SCORE_H
#define RG_SCORE_H
#include <stdint.h>
#include "rg_feat.h"
typedef struct { int32_t fam[9]; int32_t total; int32_t strong; int32_t level; } rg_verdict;
typedef struct { int32_t top; } rg_score;
void rg_score_init(rg_score *s);
void rg_score_step(rg_score *s, uint32_t now_ms, const int32_t feat[RG_NFEAT], int have_model, int32_t model_q16, rg_verdict *out);
void rg_score_clear(rg_score *s);
#endif
