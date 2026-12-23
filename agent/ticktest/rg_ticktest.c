/* 시험 전용 틱(--with ticktest). 제품 빌드에는 들어가지 않는다.
   rg_ticktest_arm 뒤 원래 틱으로 at_ms 가 지나면 rg_tick() 에 by_ms 를 한 번 더해,
   PC 가 오래 잠들었다 깨어난 것처럼 틱이 한꺼번에 건너뛰게 한다 */
#include "rg_host.h"

static uint32_t tt_base, tt_at, tt_by;
static int tt_armed, tt_done;

void rg_ticktest_arm(uint32_t at_ms, uint32_t by_ms) {
  tt_base = (uint32_t)GetTickCount();
  tt_at = at_ms;
  tt_by = by_ms;
  tt_armed = 1;
  tt_done = 0;
}

int rg_ticktest_done(void) { return tt_done; }

uint32_t rg_tick(void) {
  uint32_t raw = (uint32_t)GetTickCount();
  if (tt_armed && !tt_done && raw - tt_base >= tt_at) {
    rg_tick_skew += tt_by;
    tt_done = 1;
  }
  return raw + rg_tick_skew;
}
