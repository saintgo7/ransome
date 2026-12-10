/* 파일 하나를 살피는 비용의 상한. 개발 서버에서 재므로 구형 PC 는 10배쯤 느리다고 본다. */
#include "rg_entropy.h"
#include "rg_note.h"
#include <stdio.h>
#include <time.h>

static uint8_t buf[16384];

static double ms(clock_t t, int n) { return (double)(clock() - t) * 1000.0 / CLOCKS_PER_SEC / n; }

int main(void) {
  volatile uint32_t sum = 0;
  clock_t t;
  double note, ent;
  for (size_t i = 0; i < sizeof buf; i++) buf[i] = (uint8_t)"please help the server send data "[i % 33];
  t = clock();
  for (int i = 0; i < 200; i++) sum += (uint32_t)rg_note_score("C:\\a\\memo.txt", buf, sizeof buf);
  note = ms(t, 200);
  for (size_t i = 0; i < sizeof buf; i++) buf[i] = (uint8_t)((i * 2654435761u) >> 13);
  t = clock();
  for (int i = 0; i < 200; i++) sum += rg_entropy_q16(buf, sizeof buf);
  ent = ms(t, 200);
  printf("16KB: 협박문 %.3f ms, 무질서도 %.3f ms (상한 1.5, 0.5)\n", note, ent);
  return note > 1.5 || ent > 0.5;
}
