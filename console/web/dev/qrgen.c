/* 시험용: 표준 입력의 글을 에이전트와 같은 방식(바이트, 오류 정정 M)의 QR 로 바꿔 0·1 줄로 낸다 */
#include <stdio.h>
#include "qrcodegen.h"

int main(void) {
  static uint8_t buf[qrcodegen_BUFFER_LEN_MAX], qr[qrcodegen_BUFFER_LEN_MAX];
  size_t n = fread(buf, 1, 1000, stdin);
  if (!qrcodegen_encodeBinary(buf, n, qr, qrcodegen_Ecc_MEDIUM, 1, 40, qrcodegen_Mask_AUTO, false)) return 1;
  for (int y = 0; y < qrcodegen_getSize(qr); y++) {
    for (int x = 0; x < qrcodegen_getSize(qr); x++) putchar(qrcodegen_getModule(qr, x, y) ? '1' : '0');
    putchar('\n');
  }
  return 0;
}
