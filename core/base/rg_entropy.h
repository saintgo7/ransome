#ifndef RG_ENTROPY_H
#define RG_ENTROPY_H

#include <stddef.h>
#include <stdint.h>

uint32_t rg_entropy_q16(const uint8_t *buf, size_t len);
int rg_sample_plan(uint64_t file_size, uint64_t off[8], uint32_t len[8]);

#endif /* RG_ENTROPY_H */