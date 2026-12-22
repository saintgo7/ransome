/* 감시 서비스의 다시 띄우기 제한(rg_svc_rate.h)이 틱이 2^31·2^32 를 넘어도 맞는지 본다 */
#include <stdio.h>
#include <string.h>
#include "rg_svc_rate.h"

static int bad;

static void expect(int got, int want, const char *what, uint32_t t0)
{
  if (got != want) { printf("다시 띄우기 제한 틀림: %s (시작 틱 %lu)\n", what, (unsigned long)t0); bad = 1; }
}

static void fill(rg_rate *r, uint32_t t0)
{
  int i;
  memset(r, 0, sizeof *r);
  for (i = 0; i < RG_RATE_SLOTS; i++) expect(rg_rate_allow(r, t0 + (uint32_t)i * 1000u), 1, "처음 10번은 허락", t0);
}

int main(void)
{
  static const uint32_t starts[] = { 0u, 1000u, 0x7FFFF000u, 0x80000000u, 0xFFFFF000u, 2787893211u };
  size_t k;
  for (k = 0; k < sizeof starts / sizeof starts[0]; k++) {
    uint32_t t0 = starts[k];
    rg_rate r;
    fill(&r, t0);
    expect(rg_rate_allow(&r, t0 + 20000u), 0, "1시간 안 11번째는 거절", t0);
    fill(&r, t0);
    expect(rg_rate_allow(&r, t0 + 9000u + RG_RATE_WINDOW_MS), 1, "1시간 지나면 허락", t0);
    /* 10번 띄운 뒤 24.8~49.7일 조용했다가 에이전트가 죽은 경우: 옛 비교는 모두 '최근'으로 셌다 */
    fill(&r, t0);
    expect(rg_rate_allow(&r, t0 + 0x80000000u + 60000u), 1, "24.8일 뒤 허락", t0);
    fill(&r, t0);
    expect(rg_rate_allow(&r, t0 + 0xF0000000u), 1, "46일 뒤 허락", t0);
  }
  if (!bad) printf("다시 띄우기 제한 시험 %u곳 통과\n", (unsigned)(sizeof starts / sizeof starts[0]));
  return bad;
}
