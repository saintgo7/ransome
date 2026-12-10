#include <string.h>
#include "rg_qrtext.h"

#define PC_KEEP 16u /* 연락처를 자르기 전에 PC 이름에 남겨 두는 바이트 */

typedef struct { char *p; size_t n; } buf;

uint16_t rg_crc16(const void *data, size_t n) {
  const uint8_t *p = data;
  uint32_t c = 0xFFFFu;
  while (n--) {
    c ^= (uint32_t)*p++ << 8;
    for (int i = 0; i < 8; i++) c = (c & 0x8000u) != 0 ? (c << 1 ^ 0x1021u) & 0xFFFFu : c << 1;
  }
  return (uint16_t)c;
}

/* 줄이 깨지지 않게 제어 문자는 빈칸으로 바꾼다 */
static void put(buf *b, const char *s, size_t n) {
  for (; n-- && b->n < RG_QRTEXT_MAX; s++) b->p[b->n++] = (unsigned char)*s < 0x20u || *s == 0x7F ? ' ' : *s;
}
static void str(buf *b, const char *s) { put(b, s, strlen(s)); }
static void line(buf *b) { if (b->n < RG_QRTEXT_MAX) b->p[b->n++] = '\n'; }

static void num(buf *b, uint32_t v, uint32_t base, int width) {
  char t[10];
  int i = 10;
  do { t[--i] = "0123456789ABCDEF"[v % base]; v /= base; } while (v != 0 || 10 - i < width);
  put(b, t + i, (size_t)(10 - i));
}

/* n 바이트 이하로 줄이되 글자 가운데서 자르지 않는다 */
static size_t cut(const char *s, size_t n) {
  if (strlen(s) <= n) return strlen(s);
  while (n > 0 && ((unsigned char)s[n] & 0xC0u) == 0x80u) n--;
  return n;
}

static size_t build(const rg_qrtext_in *in, char *out, size_t pc, size_t contact) {
  buf b = { out, 0 };
  size_t digits;
  uint16_t crc;
  str(&b, "RG1 L"); num(&b, (uint32_t)in->level, 10, 1);
  str(&b, " "); num(&b, (uint32_t)in->year, 10, 4);
  str(&b, "-"); num(&b, (uint32_t)in->month, 10, 2);
  str(&b, "-"); num(&b, (uint32_t)in->day, 10, 2);
  str(&b, " "); num(&b, (uint32_t)in->hour, 10, 2);
  str(&b, ":"); num(&b, (uint32_t)in->minute, 10, 2);
  str(&b, " "); put(&b, in->pc, pc); line(&b);
  str(&b, "F:");
  digits = b.n;
  for (uint32_t i = 0; i < 9; i++) if (in->fam[i] > 0) num(&b, i + 1, 10, 1);
  if (b.n == digits) str(&b, "0");
  str(&b, " N:"); num(&b, in->files, 10, 1);
  str(&b, " ID:"); num(&b, in->id, 16, 8);
  crc = rg_crc16(out, b.n);
  str(&b, " C:"); num(&b, crc, 16, 4); line(&b);
  for (int i = 0; i < 3; i++) { str(&b, in->act[i]); line(&b); }
  put(&b, in->contact, contact); line(&b);
  out[b.n] = '\0';
  return b.n;
}

size_t rg_qrtext(const rg_qrtext_in *in, char *out) {
  size_t room = RG_QRTEXT_MAX - build(in, out, 0, 0);
  size_t pc = strlen(in->pc), contact = strlen(in->contact);
  if (pc + contact > room) {
    size_t keep = pc < PC_KEEP ? pc : PC_KEEP;
    pc = cut(in->pc, room > contact + keep ? room - contact : keep < room ? keep : room);
    contact = cut(in->contact, room - pc);
  }
  return build(in, out, pc, contact);
}
