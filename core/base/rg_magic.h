#ifndef RG_MAGIC_H
#define RG_MAGIC_H

#include <stddef.h>
#include <stdint.h>

int rg_ext_mismatch(const char *path, const uint8_t *head, size_t n);
int rg_double_ext(const char *path);

#endif /* RG_MAGIC_H */