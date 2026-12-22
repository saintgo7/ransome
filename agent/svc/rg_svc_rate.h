#ifndef RG_SVC_RATE_H
#define RG_SVC_RATE_H
/* 감시 서비스가 에이전트를 다시 띄우는 횟수 제한: 1시간 안에 10번까지.
   틱은 49.7일마다 돌고 24.8일이 지나면 부호가 바뀌므로 부호 없는 차이로만 견준다 */
#include <stdint.h>

#define RG_RATE_SLOTS 10
#define RG_RATE_WINDOW_MS 3600000u

typedef struct {
  uint32_t at[RG_RATE_SLOTS];
  int n;
  int slot;
} rg_rate;

static inline int rg_rate_allow(rg_rate *r, uint32_t now)
{
  int i, recent = 0;
  for (i = 0; i < r->n; i++)
    if ((uint32_t)(now - r->at[i]) < RG_RATE_WINDOW_MS) recent++;
  if (recent >= RG_RATE_SLOTS) return 0;
  r->at[r->slot] = now;
  r->slot = (r->slot + 1) % RG_RATE_SLOTS;
  if (r->n < RG_RATE_SLOTS) r->n++;
  return 1;
}
#endif
