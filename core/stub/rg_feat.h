#ifndef RG_FEAT_H
#define RG_FEAT_H
#include <stdint.h>
#define RG_NFEAT 40
typedef struct { uint32_t bad, canary, mod; } rg_feat;
void rg_feat_init(rg_feat *f);
void rg_feat_push(rg_feat *f, const uint8_t ev[48]);
void rg_feat_set_ctx(rg_feat *f, int32_t wr_kbps, int32_t age_s, int32_t loc, int32_t src_caps, int32_t elevated);
void rg_feat_vector(rg_feat *f, uint32_t now_ms, int32_t out[RG_NFEAT]);
#endif
