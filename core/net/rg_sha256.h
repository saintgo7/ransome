#ifndef RG_SHA256_H
#define RG_SHA256_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint32_t h[8];
  uint32_t len_lo, len_hi; /* 지금까지 넣은 바이트 수 */
  uint8_t buf[64];
  uint32_t n;
} rg_sha256;

void rg_sha256_init(rg_sha256 *s);
void rg_sha256_update(rg_sha256 *s, const uint8_t *p, size_t n);
void rg_sha256_final(rg_sha256 *s, uint8_t out[32]);
void rg_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *p, size_t n, uint8_t out[32]);
uint32_t rg_crc32(const uint8_t *p, size_t n);
#endif