#ifndef RG_QRTEXT_H
#define RG_QRTEXT_H
/* QR 글 RGQ1. 창과 무관한 순수 C */
#include <stddef.h>
#include <stdint.h>
#define RG_QRTEXT_MAX 300

typedef struct {
  int level, year, month, day, hour, minute;
  uint32_t files, id;
  const int32_t *fam;    /* 9개 */
  const char *pc;        /* 아래 글은 모두 UTF-8 */
  const char *act[3];
  const char *contact;
} rg_qrtext_in;

uint16_t rg_crc16(const void *data, size_t n); /* CCITT-FALSE */
/* out 은 RG_QRTEXT_MAX + 1 바이트. 쓴 바이트 수를 돌려준다. 여섯 줄 모두 \n 으로 끝난다 */
size_t rg_qrtext(const rg_qrtext_in *in, char *out);
#endif
