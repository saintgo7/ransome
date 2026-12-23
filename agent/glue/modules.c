/* 빌드에 넣은 모듈의 등록 표. tools/mk/agent.sh 가 RG_WITH_* 를 정한다 */
#include "rg_host.h"
uint32_t rg_tick_skew;
#ifndef RG_WITH_TICKTEST /* 시험 빌드는 agent/ticktest 가 정한다 */
uint32_t rg_tick(void) { return (uint32_t)GetTickCount() + rg_tick_skew; }
#endif
#ifdef RG_WITH_SENSE
extern const rg_module rg_mod_sense;
#endif
#ifdef RG_WITH_WINSRC
extern const rg_module rg_mod_winsrc;
#endif
#ifdef RG_WITH_LAN
extern const rg_module rg_mod_lan;
#endif
#ifdef RG_WITH_SVC
extern const rg_module rg_mod_svc;
#endif
extern const rg_module rg_mod_ui;
const rg_module *const rg_modules[] = {
#ifdef RG_WITH_SENSE
  &rg_mod_sense,
#endif
#ifdef RG_WITH_WINSRC
  &rg_mod_winsrc,
#endif
#ifdef RG_WITH_LAN
  &rg_mod_lan,
#endif
#ifdef RG_WITH_SVC
  &rg_mod_svc,
#endif
  &rg_mod_ui,
  NULL
};
