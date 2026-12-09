/* 기준 벡터 대조: 표준 입력의 줄(열쇠 | 패킷)을 풀어 다시 만들어 같은 바이트인지 본다 */
#include <stdio.h>
#include <string.h>
#include "rg_msg.h"
#include "rg_sha256.h"
static int hx(const char *s, uint8_t *o, int n) { for (int i = 0; i < n; i++) { unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0; o[i] = (uint8_t)v; } return 1; }
int main(void) {
  char k[100], p[300]; int bad = 0, n = 0;
  while (scanf("%99s %299s", k, p) == 2) {
    uint8_t key[32], in[128], out[128]; rg_msg m; n++;
    if (!hx(k, key, 32) || !hx(p, in, 128)) return 2;
    int r = rg_msg_get(in, 128, key, &m); if (r) { printf("받기 실패 %d\n", r); bad++; continue; }
    rg_msg_put(out, &m, key); if (memcmp(in, out, 128)) { printf("바이트가 다름 #%d\n", n); bad++; }
    for (int i = 0; i < 128; i++) { in[i] ^= 1; if (rg_msg_get(in, 128, key, &m) == 0) { printf("바뀐 바이트 %d 를 받음\n", i); bad++; } in[i] ^= 1; }
    if (rg_msg_get(in, 127, key, &m) != -1) bad++;
  }
  printf("벡터 %d개, 어긋남 %d\n", n, bad); return bad || !n;
}
