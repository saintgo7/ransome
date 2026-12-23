/* 틱(ms) 기한 비교. stdint 만 쓴다(gates/lib/tick_due.c 가 네이티브로 시험한다).
   GetTickCount 는 49.7일마다 한 바퀴 돌고, 잠자기·최대 절전 동안에도 흐른다(Microsoft 문서).
   now 에서 기한을 뺀 값을 부호 있는 32비트로 보고 0 이상인지 견주면, 2^31 ms(24.8일) 넘게 멈췄다 깨어난 뒤 기한을 미래로 보아 감시가 멈췄다(4판까지).
   여기서는 기한이 '앞으로 horizon ms 안'일 때만 아직으로 보고, 그 밖은 모두 지난 것으로 본다.
   남는 틈: 멈춘 시간이 2^32 의 배수에서 horizon 안으로 모자라면 기한이 아직으로 보여 최대 horizon 만큼 늦는다 */
#ifndef RG_TICK_H
#define RG_TICK_H
#include <stdint.h>

#define RG_TICK_MAX_AHEAD_MS 60000u /* 기한은 이보다 멀리 잡지 않는다(rg_tick_after 가 자른다) */
#define RG_TICK_FAR_MS 120000u      /* 이보다 멀리 앞에 있는 기한은 있을 수 없다: 지난 것으로 본다 */

/* now + min(ms, 60초). 0 을 내지 않는다(0 을 '없음'으로 쓰는 곳이 있다) */
static inline uint32_t rg_tick_after(uint32_t now, uint32_t ms)
{
  uint32_t d = now + (ms > RG_TICK_MAX_AHEAD_MS ? RG_TICK_MAX_AHEAD_MS : ms);
  return d ? d : 1u;
}

/* 기한이 now 뒤 1..horizon ms 에 있을 때만 0(아직), 그 밖은 1(됨) */
static inline int rg_tick_due_in(uint32_t now, uint32_t deadline, uint32_t horizon)
{
  return (uint32_t)(deadline - now - 1u) >= horizon;
}

/* 기한을 잡은 시계가 견주는 now 보다 조금(수십 초까지) 새것이어도 맞도록 120초 창을 쓴다 */
static inline int rg_tick_due(uint32_t now, uint32_t deadline) { return rg_tick_due_in(now, deadline, RG_TICK_FAR_MS); }

/* since 부터 ms 가 지났나. since 가 now 보다 조금 앞이어도 '아직'이다(49일 지난 것으로 보지 않는다) */
static inline int rg_tick_passed(uint32_t now, uint32_t since, uint32_t ms)
{
  return rg_tick_due_in(now, since + ms, ms + RG_TICK_FAR_MS);
}
#endif
