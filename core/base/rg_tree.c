#include "rg_tree.h"

#include <string.h>

#define RG_TREE_HEADER_SIZE 20u
#define RG_TREE_NODE_SIZE   12u
#define RG_TREE_CRC_SIZE    4u
#define RG_TREE_LEAF        0xFFFFu

typedef struct {
    uint16_t nfeat;
    uint16_t ntrees;
    uint32_t nnodes;
    int32_t  bias_q16;
    size_t   roots_off;
    size_t   nodes_off;
    size_t   total_size;
} rg_tree_info;

static uint16_t
rd_u16(const uint8_t *p)
{
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
}

static uint32_t
rd_u32(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static int32_t
rd_i32(const uint8_t *p)
{
    uint32_t u = rd_u32(p);
    int32_t v;

    memcpy(&v, &u, sizeof(v));
    return v;
}

/* CRC-32, IEEE 802.3 reflected, init/xorout 0xFFFFFFFF (as in zlib). */
static uint32_t
crc32_ieee(const uint8_t *p, size_t n)
{
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;

    for (i = 0; i < n; ++i) {
        unsigned int bit;

        crc ^= (uint32_t)p[i];
        for (bit = 0; bit < 8u; ++bit) {
            if ((crc & 1u) != 0u) {
                crc = (crc >> 1) ^ 0xEDB88320u;
            } else {
                crc >>= 1;
            }
        }
    }
    return crc ^ 0xFFFFFFFFu;
}

/* Checks -1, -2 and -3, and fills in the layout information. */
static int
rg_tree_header(const uint8_t *blob, size_t n, rg_tree_info *info)
{
    uint32_t nnodes;
    size_t roots_bytes;
    size_t total;

    if (blob == NULL || n < (size_t)RG_TREE_HEADER_SIZE) {
        return -1;
    }
    if (memcmp(blob, "RGT1", 4u) != 0) {
        return -2;
    }
    if (rd_u16(blob + 4) != 1u) {
        return -2;
    }
    if (rd_u16(blob + 10) != 0u) {
        return -2;
    }

    info->nfeat = rd_u16(blob + 6);
    info->ntrees = rd_u16(blob + 8);
    nnodes = rd_u32(blob + 12);
    info->bias_q16 = rd_i32(blob + 16);

    if (info->nfeat < 1 || info->nfeat > RG_TREE_FEATURES_MAX) {
        return -3;
    }
    if (info->ntrees < 1 || info->ntrees > 512) {
        return -3;
    }
    if (nnodes < 1u || nnodes > 65535u) {
        return -3;
    }

    roots_bytes = (size_t)info->ntrees * 2u;
    if ((info->ntrees & 1u) != 0u) {
        roots_bytes += 2u;
    }
    total = (size_t)RG_TREE_HEADER_SIZE
          + roots_bytes
          + (size_t)nnodes * (size_t)RG_TREE_NODE_SIZE
          + (size_t)RG_TREE_CRC_SIZE;
    if (n != total) {
        return -3;
    }

    info->nnodes = nnodes;
    info->roots_off = (size_t)RG_TREE_HEADER_SIZE;
    info->nodes_off = (size_t)RG_TREE_HEADER_SIZE + roots_bytes;
    info->total_size = total;
    return 0;
}

/* Check -4. */
static int
rg_tree_crc_check(const uint8_t *blob, const rg_tree_info *info)
{
    size_t crc_off = info->total_size - (size_t)RG_TREE_CRC_SIZE;
    uint32_t stored = rd_u32(blob + crc_off);
    uint32_t actual = crc32_ieee(blob, crc_off);

    return stored == actual ? 0 : -4;
}

/* Check -5: root table, padding, and every node. */
static int
rg_tree_structure(const uint8_t *blob, const rg_tree_info *info)
{
    const uint8_t *roots = blob + info->roots_off;
    const uint8_t *nodes = blob + info->nodes_off;
    uint32_t i;

    for (i = 0; i < (uint32_t)info->ntrees; ++i) {
        if ((uint32_t)rd_u16(roots + (size_t)i * 2u) >= info->nnodes) {
            return -5;
        }
    }
    if ((info->ntrees & 1u) != 0u) {
        if (rd_u16(roots + (size_t)info->ntrees * 2u) != 0u) {
            return -5;
        }
    }

    for (i = 0; i < info->nnodes; ++i) {
        const uint8_t *node = nodes + (size_t)i * (size_t)RG_TREE_NODE_SIZE;
        uint16_t feature = rd_u16(node);
        uint16_t left = rd_u16(node + 2);
        uint16_t right = rd_u16(node + 4);
        uint16_t reserved = rd_u16(node + 6);

        if (reserved != 0u) {
            return -5;
        }
        if (feature == (uint16_t)RG_TREE_LEAF) {
            if (left != 0u || right != 0u) {
                return -5;
            }
        } else {
            if ((uint32_t)feature >= (uint32_t)info->nfeat) {
                return -5;
            }
            if ((uint32_t)left <= i || (uint32_t)left >= info->nnodes) {
                return -5;
            }
            if ((uint32_t)right <= i || (uint32_t)right >= info->nnodes) {
                return -5;
            }
        }
    }
    return 0;
}

int
rg_tree_check(const uint8_t *blob, size_t n)
{
    rg_tree_info info;
    int rc;

    rc = rg_tree_header(blob, n, &info);
    if (rc != 0) {
        return rc;
    }
    rc = rg_tree_crc_check(blob, &info);
    if (rc != 0) {
        return rc;
    }
    return rg_tree_structure(blob, &info);
}

int
rg_tree_eval(const uint8_t *blob, size_t n, const int32_t *feat, size_t nfeat, int32_t *out_q16)
{
    rg_tree_info info;
    int64_t acc;
    uint32_t t;
    int rc;

    if (out_q16 == NULL) {
        return -1;
    }
    rc = rg_tree_header(blob, n, &info);
    if (rc != 0) {
        return rc;
    }
    if (nfeat != (size_t)info.nfeat) {
        return -3;
    }
    if (feat == NULL) {
        return -1;
    }

    /*
     * Structural validation only: the CRC is an integrity check and is
     * deliberately left to rg_tree_check.  Everything needed to keep the
     * traversal below memory-safe is verified here.
     */
    rc = rg_tree_structure(blob, &info);
    if (rc != 0) {
        return rc;
    }

    acc = (int64_t)info.bias_q16;
    for (t = 0; t < (uint32_t)info.ntrees; ++t) {
        uint32_t idx = (uint32_t)rd_u16(blob + info.roots_off + (size_t)t * 2u);

        for (;;) {
            const uint8_t *node = blob + info.nodes_off
                                + (size_t)idx * (size_t)RG_TREE_NODE_SIZE;
            uint16_t feature = rd_u16(node);
            int32_t value = rd_i32(node + 8);

            if (feature == (uint16_t)RG_TREE_LEAF) {
                acc += (int64_t)value;
                break;
            }
            if (feat[feature] <= value) {
                idx = (uint32_t)rd_u16(node + 2);
            } else {
                idx = (uint32_t)rd_u16(node + 4);
            }
        }
    }

    if (acc > (int64_t)INT32_MAX) {
        *out_q16 = INT32_MAX;
    } else if (acc < (int64_t)INT32_MIN) {
        *out_q16 = INT32_MIN;
    } else {
        *out_q16 = (int32_t)acc;
    }
    return 0;
}