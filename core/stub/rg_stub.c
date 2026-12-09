/* 대역 코어: 미끼가 바뀌면 3단계, 매직 불일치 8건이면 2단계. 껍데기 시험에만 쓴다 */
#include <string.h>
#include "rg_event.h"
#include "rg_score.h"
void rg_feat_init(rg_feat *f) { memset(f, 0, sizeof *f); }
void rg_feat_push(rg_feat *f, const uint8_t ev[48]) {
  rg_event e;
  rg_event_get(ev, &e);
  if ((e.flags & RG_F_CANARY) != 0 && ((e.flags & RG_F_CANARY_BAD) != 0 || e.kind == RG_EV_RENAME)) f->canary++;
  if ((e.flags & RG_F_MAGIC_BAD) != 0) f->bad++;
  if (e.kind == RG_EV_MODIFY) f->mod++;
}
void rg_feat_set_ctx(rg_feat *f, int32_t a, int32_t b, int32_t c, int32_t d, int32_t e) { (void)f; (void)a; (void)b; (void)c; (void)d; (void)e; }
void rg_feat_vector(rg_feat *f, uint32_t now, int32_t out[RG_NFEAT]) {
  (void)now; memset(out, 0, sizeof(int32_t) * RG_NFEAT);
  out[1] = (int32_t)f->mod; out[9] = (int32_t)f->bad; out[23] = (int32_t)f->canary;
}
void rg_score_init(rg_score *s) { s->top = 0; }
void rg_score_clear(rg_score *s) { s->top = 0; }
void rg_score_step(rg_score *s, uint32_t now, const int32_t feat[RG_NFEAT], int have_model, int32_t q, rg_verdict *o) {
  int32_t lv = feat[23] > 0 ? 3 : feat[9] >= 8 ? 2 : feat[9] >= 1 ? 1 : 0;
  (void)now; (void)have_model; (void)q;
  memset(o, 0, sizeof *o);
  if (lv > s->top) s->top = lv;
  o->fam[0] = feat[9] > 12 ? 60 : feat[9] * 5; o->fam[1] = feat[23] ? 55 : 0;
  o->total = o->fam[0] + o->fam[1]; o->strong = (o->fam[0] >= 25) + (o->fam[1] >= 25); o->level = s->top;
}
