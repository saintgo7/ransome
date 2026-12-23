/* 틱 기한 도우미(agent/include/rg_tick.h)가 틱이 2^31·2^32 를 넘거나 오래 멈췄다 깨어나도 맞는지 본다.
   2026-12-24(5판): 부호 있는 비교 (int32_t)(now - 기한) 는 2^31 넘게 멈춘 뒤 기한을 미래로 보아 감시가 멈췄다 */
#include <stdio.h>
#include "rg_tick.h"

static int bad;
static unsigned long n;

static void ex(int got, int want, const char *what, uint32_t t0, uint32_t k)
{
  n++;
  if (got != want) { printf("틱 기한 틀림: %s (시작 틱 %lu, 간격 %lu)\n", what, (unsigned long)t0, (unsigned long)k); bad = 1; }
}

/* 4판까지의 규칙. 결함을 시험으로 남기려고만 쓴다 */
static int old_due(uint32_t now, uint32_t d) { return (uint32_t)(now - d) < 0x80000000u; }

int main(void)
{
  static const uint32_t starts[] = { 0u, 1u, 1000u, 0x7FFFF000u, 0x7FFFFFFFu, 0x80000000u, 0xFFFF0000u, 0xFFFFF000u, 0xFFFFFFFFu, 2787893211u };
  static const uint32_t ks[] = { 1u, 250u, 1000u, 2000u, 4000u, 30000u, 60000u };
  size_t a, b;
  for (a = 0; a < sizeof starts / sizeof *starts; a++)
    for (b = 0; b < sizeof ks / sizeof *ks; b++) {
      uint32_t t0 = starts[a], k = ks[b], d = rg_tick_after(t0, k), off = d - t0; /* off 는 k, 합이 0 이면 k+1 */
      ex(off == k || (off == k + 1u && (uint32_t)(t0 + k) == 0u), 1, "rg_tick_after = now + ms", t0, k);
      ex(d != 0u, 1, "rg_tick_after 는 0 을 내지 않음", t0, k);
      ex(rg_tick_due(t0, d), 0, "잡은 때에는 아직", t0, k);
      ex(rg_tick_due(t0 + off - 1u, d), 0, "1ms 전에는 아직", t0, k);
      ex(rg_tick_due(t0 + off, d), 1, "기한에 됨", t0, k);
      ex(rg_tick_due(t0 + off + 250u, d), 1, "기한 250ms 뒤", t0, k);
      ex(rg_tick_due(t0 + off + 0x7FFFFFFFu, d), 1, "기한 2^31-1 뒤", t0, k);
      ex(old_due(t0 + off + 0x80000000u, d), 0, "옛 규칙은 2^31 뒤에 못 봄(결함 기록)", t0, k);
      ex(rg_tick_due(t0 + off + 0x80000000u, d), 1, "기한 2^31 뒤", t0, k);
      ex(old_due(t0 + off + 0x80000001u, d), 0, "옛 규칙은 2^31+1 뒤에 못 봄(결함 기록)", t0, k);
      ex(rg_tick_due(t0 + off + 0x80000001u, d), 1, "기한 2^31+1 뒤", t0, k);
      ex(rg_tick_due(t0 + off + 0xC0000000u, d), 1, "기한 37일 뒤", t0, k);
      ex(rg_tick_due(t0 + off - RG_TICK_FAR_MS - 1u, d), 1, "2^32 한 바퀴에서 FAR 밖(기한 뒤 2^32-FAR-1)", t0, k);
      ex(rg_tick_due(t0 + off - RG_TICK_FAR_MS, d), 0, "남는 틈: 한 바퀴에서 FAR 안이면 아직으로 보임", t0, k);
      ex(rg_tick_due(t0 + off - RG_TICK_FAR_MS + RG_TICK_FAR_MS, d), 1, "남는 틈은 FAR ms 안에 끝남", t0, k);
      ex(rg_tick_due(t0 - 60000u, rg_tick_after(t0, k)), 0, "60초 늦은 now 로 견줘도 아직(쏟아지지 않음)", t0, k);
      ex(rg_tick_passed(t0 + k - 1u, t0, k), 0, "경과: 1ms 전", t0, k);
      ex(rg_tick_passed(t0 + k, t0, k), 1, "경과: 그때", t0, k);
      ex(rg_tick_passed(t0 + k + 0x80000005u, t0, k), 1, "경과: 2^31 넘게 뒤", t0, k);
      ex(rg_tick_passed(t0 + 0xF0000000u, t0, k), 1, "경과: 46일 뒤", t0, k);
      ex(rg_tick_passed(t0 - 10u, t0, k), 0, "경과: 시작이 now 보다 10ms 앞", t0, k);
      ex(rg_tick_passed(t0 - 60000u, t0, k), 0, "경과: 시작이 now 보다 60초 앞", t0, k);
    }
  ex(rg_tick_after(5u, 600000u) == 5u + RG_TICK_MAX_AHEAD_MS, 1, "60초 넘는 간격은 60초로 자름", 5u, 600000u);
  ex(rg_tick_after(0u - 250u, 250u) == 1u, 1, "합이 0 이면 1", 0u - 250u, 250u);
  ex(rg_tick_due(77u, 77u), 1, "기한 == now", 77u, 0u);
  ex(rg_tick_due_in(1000u, 1250u, 250u), 0, "주 반복문: 250ms 안은 아직", 1000u, 250u);
  ex(rg_tick_due_in(1000u, 1000u, 250u), 1, "주 반복문: 기한 == now", 1000u, 250u);
  ex(rg_tick_due_in(1000u + 0x80000000u, 1250u, 250u), 1, "주 반복문: 2^31 멈춘 뒤 바로", 1000u, 250u);
  ex(rg_tick_due_in(1000u + 3000000000u, 1250u, 250u), 1, "주 반복문: 30억 ms 멈춘 뒤 바로", 1000u, 250u);
  { /* 한 기한에 대해 건너뛴 양을 997ms 씩 훑으면 '아직'은 남는 틈(FAR ms)만큼만 나온다 */
    uint32_t t0 = 0x12345678u, d = rg_tick_after(t0, 30000u);
    uint64_t j, pend = 0, want = RG_TICK_FAR_MS / 997u;
    for (j = 30000u; j < 0x100000000ull + 30000ull; j += 997u) pend += !rg_tick_due(t0 + (uint32_t)j, d);
    ex(pend + 1u >= want && pend <= want + 1u, 1, "남는 틈의 크기 = FAR", t0, 30000u);
  }
  if (!bad) printf("tick helper: %lu checks ok\n", n);
  return bad;
}
