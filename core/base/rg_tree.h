#ifndef RG_TREE_H
#define RG_TREE_H

#include <stddef.h>
#include <stdint.h>

#define RG_TREE_FEATURES_MAX 64

int rg_tree_check(const uint8_t *blob, size_t n);
int rg_tree_eval(const uint8_t *blob, size_t n, const int32_t *feat, size_t nfeat, int32_t *out_q16);

#endif /* RG_TREE_H */