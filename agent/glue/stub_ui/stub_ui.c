/* 대역 화면: 단계가 바뀔 때 기록 한 줄만 남긴다 */
#include "rg_host.h"
static int last = -1;
static void on_verdict(rg_host *h, const rg_verdict *v, const int32_t feat[RG_NFEAT]) {
  char line[16] = "RG UI 0";
  (void)feat;
  if (v->level == last) return;
  last = v->level;
  line[6] = (char)('0' + v->level);
  rg_host_log(h, line);
}
const rg_module rg_mod_ui = { "ui", NULL, NULL, on_verdict, NULL };
