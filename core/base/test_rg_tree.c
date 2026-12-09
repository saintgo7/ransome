#include "rg_tree.h"

#include <stdio.h>
#include <string.h>

#define MAX_BLOB_SIZE (20u + 512u * 2u + 2u + 65535u * 12u + 4u)

#define BASE_ROOTS_OFF 20u
#define BASE_NODES_OFF 24u
#define BASE_TOTAL     64u

static uint8_t g_blob[MAX_BLOB_SIZE];
static int g_failures = 0;

#define EXPECT(cond)                                                        \
    do {                                                                    \
        if (!(cond)) {                                                      \
            (void)fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond);  \
            ++g_failures;                                                   \
        }                                                                   \
    } while (0)

static void
wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)((uint32_t)v & 0xFFu);
    p[1] = (uint8_t)((uint32_t)v >> 8);
}

static void
wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void
wr_i32(uint8_t *p, int32_t v)
{
    wr32(p, (uint32_t)v);
}

/* Independent CRC-32 (IEEE reflected) used to build test images. */
static uint32_t
test_crc32(const uint8_t *p, size_t n)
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

typedef struct {
    uint8_t *buf;
    size_t roots_off;
    size_t nodes_off;
    size_t total;
} Build;

static void
build_init(Build *b, uint8_t *buf, uint16_t nfeat, uint16_t ntrees,
           uint32_t nnodes, int32_t bias)
{
    size_t roots_bytes = (size_t)ntrees * 2u + ((ntrees & 1u) ? 2u : 0u);
    size_t total = 20u + roots_bytes + (size_t)nnodes * 12u + 4u;

    b->buf = buf;
    b->roots_off = 20u;
    b->nodes_off = 20u + roots_bytes;
    b->total = total;

    memset(buf, 0, total);
    memcpy(buf, "RGT1", 4u);
    wr16(buf + 4u, 1u);
    wr16(buf + 6u, nfeat);
    wr16(buf + 8u, ntrees);
    wr16(buf + 10u, 0u);
    wr32(buf + 12u, nnodes);
    wr_i32(buf + 16u, bias);
}

static void
build_root(Build *b, uint32_t tree, uint16_t root)
{
    wr16(b->buf + b->roots_off + (size_t)tree * 2u, root);
}

static void
build_node(Build *b, uint32_t idx, uint16_t feature, uint16_t left,
           uint16_t right, uint16_t reserved, int32_t value)
{
    uint8_t *node = b->buf + b->nodes_off + (size_t)idx * 12u;

    wr16(node + 0u, feature);
    wr16(node + 2u, left);
    wr16(node + 4u, right);
    wr16(node + 6u, reserved);
    wr_i32(node + 8u, value);
}

static void
fix_crc(uint8_t *buf, size_t total)
{
    wr32(buf + total - 4u, test_crc32(buf, total - 4u));
}

static size_t
build_finish(Build *b)
{
    fix_crc(b->buf, b->total);
    return b->total;
}

/* nfeat=1, ntrees=1, nnodes=3, bias=0; root 0 splits f0 <= 5. */
static size_t
make_base(uint8_t *buf)
{
    Build b;

    build_init(&b, buf, 1u, 1u, 3u, 0);
    build_root(&b, 0u, 0u);
    build_node(&b, 0u, 0u, 1u, 2u, 0u, 5);
    build_node(&b, 1u, 0xFFFFu, 0u, 0u, 0u, 7);
    build_node(&b, 2u, 0xFFFFu, 0u, 0u, 0u, 9);
    return build_finish(&b);
}

static void
test_crc_known_vector(void)
{
    static const uint8_t digits[9] = { '1', '2', '3', '4', '5',
                                       '6', '7', '8', '9' };

    /* Standard zlib check value for "123456789". */
    EXPECT(test_crc32(digits, 9u) == 0xCBF43926u);
}

static void
test_valid_minimal(void)
{
    Build b;
    int32_t feat[1];
    int32_t out = 0;
    size_t n;

    build_init(&b, g_blob, 1u, 1u, 1u, 5);
    build_root(&b, 0u, 0u);
    build_node(&b, 0u, 0xFFFFu, 0u, 0u, 0u, 3);
    n = build_finish(&b);

    EXPECT(n == 40u); /* 20 header + 2 root + 2 pad + 12 node + 4 CRC */
    EXPECT(rg_tree_check(g_blob, n) == 0);

    feat[0] = 123;
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == 0);
    EXPECT(out == 8);

    feat[0] = INT32_MIN;
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == 0);
    EXPECT(out == 8);

    EXPECT(rg_tree_check(g_blob, n + 1u) == -3);
    EXPECT(rg_tree_check(g_blob, n - 1u) == -3);
    EXPECT(rg_tree_check(g_blob, 19u) == -1);
}

static void
test_split_multi(void)
{
    Build b;
    int32_t feat[2];
    int32_t out = 0;
    size_t n;

    build_init(&b, g_blob, 2u, 3u, 6u, 1);
    build_root(&b, 0u, 0u);
    build_root(&b, 1u, 3u);
    build_root(&b, 2u, 5u);
    build_node(&b, 0u, 0u, 1u, 2u, 0u, 10);
    build_node(&b, 1u, 0xFFFFu, 0u, 0u, 0u, 100);
    build_node(&b, 2u, 0xFFFFu, 0u, 0u, 0u, 200);
    build_node(&b, 3u, 1u, 4u, 5u, 0u, -5);
    build_node(&b, 4u, 0xFFFFu, 0u, 0u, 0u, -50);
    build_node(&b, 5u, 0xFFFFu, 0u, 0u, 0u, -60);
    n = build_finish(&b);

    EXPECT(rg_tree_check(g_blob, n) == 0);

    feat[0] = 10;
    feat[1] = -5;
    EXPECT(rg_tree_eval(g_blob, n, feat, 2u, &out) == 0);
    EXPECT(out == -9);

    feat[0] = 11;
    feat[1] = -4;
    EXPECT(rg_tree_eval(g_blob, n, feat, 2u, &out) == 0);
    EXPECT(out == 81);

    /* nfeat mismatch is -3 and leaves out untouched. */
    out = 1234;
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == -3);
    EXPECT(out == 1234);
    EXPECT(rg_tree_eval(g_blob, n, feat, 3u, &out) == -3);
    EXPECT(out == 1234);

    /* Odd ntrees: padding word must be zero. */
    wr16(g_blob + 20u + 3u * 2u, 1u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + 20u + 3u * 2u, 0u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == 0);
}

static void
test_saturation(void)
{
    Build b;
    int32_t feat[1];
    int32_t out = 0;
    size_t n;
    uint32_t i;

    feat[0] = 0;

    /* Positive overflow of the 64-bit accumulator. */
    build_init(&b, g_blob, 1u, 512u, 512u, INT32_MAX);
    for (i = 0; i < 512u; ++i) {
        build_root(&b, i, (uint16_t)i);
        build_node(&b, i, 0xFFFFu, 0u, 0u, 0u, INT32_MAX);
    }
    n = build_finish(&b);
    EXPECT(rg_tree_check(g_blob, n) == 0);
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == 0);
    EXPECT(out == INT32_MAX);

    /* Negative overflow of the 64-bit accumulator. */
    build_init(&b, g_blob, 1u, 512u, 512u, INT32_MIN);
    for (i = 0; i < 512u; ++i) {
        build_root(&b, i, (uint16_t)i);
        build_node(&b, i, 0xFFFFu, 0u, 0u, 0u, INT32_MIN);
    }
    n = build_finish(&b);
    EXPECT(rg_tree_check(g_blob, n) == 0);
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == 0);
    EXPECT(out == INT32_MIN);

    /* A 32-bit accumulator would wrap to -1 here; 64-bit must saturate. */
    build_init(&b, g_blob, 1u, 2u, 2u, INT32_MAX);
    build_root(&b, 0u, 0u);
    build_root(&b, 1u, 1u);
    build_node(&b, 0u, 0xFFFFu, 0u, 0u, 0u, INT32_MAX);
    build_node(&b, 1u, 0xFFFFu, 0u, 0u, 0u, 1);
    n = build_finish(&b);
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == 0);
    EXPECT(out == INT32_MAX);

    /* In-range negative accumulation. */
    build_init(&b, g_blob, 1u, 2u, 2u, -100);
    build_root(&b, 0u, 0u);
    build_root(&b, 1u, 1u);
    build_node(&b, 0u, 0xFFFFu, 0u, 0u, 0u, -30);
    build_node(&b, 1u, 0xFFFFu, 0u, 0u, 0u, -20);
    n = build_finish(&b);
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == 0);
    EXPECT(out == -150);
}

static void
test_bad_child_order(void)
{
    Build b;
    size_t n;

    build_init(&b, g_blob, 1u, 1u, 4u, 0);
    build_root(&b, 0u, 2u);
    build_node(&b, 0u, 0xFFFFu, 0u, 0u, 0u, 1);
    build_node(&b, 1u, 0xFFFFu, 0u, 0u, 0u, 2);
    build_node(&b, 2u, 0u, 1u, 3u, 0u, 0); /* left < parent */
    build_node(&b, 3u, 0xFFFFu, 0u, 0u, 0u, 3);
    n = build_finish(&b);
    EXPECT(rg_tree_check(g_blob, n) == -5);

    build_node(&b, 2u, 0u, 3u, 1u, 0u, 0); /* right < parent */
    n = build_finish(&b);
    EXPECT(rg_tree_check(g_blob, n) == -5);

    build_node(&b, 2u, 0u, 3u, 3u, 0u, 0); /* equal children, both valid */
    n = build_finish(&b);
    EXPECT(rg_tree_check(g_blob, n) == 0);
}

static void
test_check_errors(void)
{
    size_t n = make_base(g_blob);

    EXPECT(n == BASE_TOTAL);

    /* -1: NULL or too short for the header. */
    EXPECT(rg_tree_check(NULL, n) == -1);
    EXPECT(rg_tree_check(NULL, 0u) == -1);
    EXPECT(rg_tree_check(g_blob, 0u) == -1);
    EXPECT(rg_tree_check(g_blob, 19u) == -1);

    /* -2: magic, version, header reserved. */
    g_blob[0] = (uint8_t)'X';
    EXPECT(rg_tree_check(g_blob, n) == -2);
    g_blob[0] = (uint8_t)'R';
    wr16(g_blob + 4u, 2u);
    EXPECT(rg_tree_check(g_blob, n) == -2);
    wr16(g_blob + 4u, 1u);
    wr16(g_blob + 10u, 1u);
    EXPECT(rg_tree_check(g_blob, n) == -2);
    wr16(g_blob + 10u, 0u);

    /* -2 precedes -3. */
    g_blob[0] = (uint8_t)'X';
    wr16(g_blob + 6u, 0u);
    EXPECT(rg_tree_check(g_blob, n) == -2);
    g_blob[0] = (uint8_t)'R';
    wr16(g_blob + 6u, 1u);
    EXPECT(rg_tree_check(g_blob, n) == 0);

    /* -3: counts out of range. */
    wr16(g_blob + 6u, 0u);
    EXPECT(rg_tree_check(g_blob, n) == -3);
    wr16(g_blob + 6u, 1u);
    wr16(g_blob + 6u, 65u);
    EXPECT(rg_tree_check(g_blob, n) == -3);
    wr16(g_blob + 6u, 1u);
    wr16(g_blob + 8u, 0u);
    EXPECT(rg_tree_check(g_blob, n) == -3);
    wr16(g_blob + 8u, 1u);
    wr16(g_blob + 8u, 513u);
    EXPECT(rg_tree_check(g_blob, n) == -3);
    wr16(g_blob + 8u, 1u);
    wr32(g_blob + 12u, 0u);
    EXPECT(rg_tree_check(g_blob, n) == -3);
    wr32(g_blob + 12u, 3u);
    wr32(g_blob + 12u, 65536u);
    EXPECT(rg_tree_check(g_blob, n) == -3);
    wr32(g_blob + 12u, 3u);

    /* -3: total size must match exactly. */
    EXPECT(rg_tree_check(g_blob, n - 1u) == -3);
    EXPECT(rg_tree_check(g_blob, n + 1u) == -3);
    EXPECT(rg_tree_check(g_blob, 20u) == -3);

    /* -3 precedes -4. */
    g_blob[n - 1u] = (uint8_t)(g_blob[n - 1u] ^ 1u);
    wr16(g_blob + 6u, 0u);
    EXPECT(rg_tree_check(g_blob, n) == -3);
    wr16(g_blob + 6u, 1u);
    g_blob[n - 1u] = (uint8_t)(g_blob[n - 1u] ^ 1u);
    EXPECT(rg_tree_check(g_blob, n) == 0);

    /* -4: CRC mismatch. */
    g_blob[BASE_NODES_OFF + 8u] = (uint8_t)(g_blob[BASE_NODES_OFF + 8u] ^ 1u);
    EXPECT(rg_tree_check(g_blob, n) == -4);
    g_blob[BASE_NODES_OFF + 8u] = (uint8_t)(g_blob[BASE_NODES_OFF + 8u] ^ 1u);
    EXPECT(rg_tree_check(g_blob, n) == 0);

    /* -5: root index out of range. */
    wr16(g_blob + BASE_ROOTS_OFF, 3u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_ROOTS_OFF, 0u);
    fix_crc(g_blob, n);

    /* -5: split feature out of range. */
    wr16(g_blob + BASE_NODES_OFF + 0u, 1u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_NODES_OFF + 0u, 0u);
    fix_crc(g_blob, n);

    /* -5: child index not strictly greater than parent. */
    wr16(g_blob + BASE_NODES_OFF + 2u, 0u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_NODES_OFF + 2u, 1u);
    fix_crc(g_blob, n);

    /* -5: child index >= nnodes. */
    wr16(g_blob + BASE_NODES_OFF + 2u, 3u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_NODES_OFF + 2u, 1u);
    fix_crc(g_blob, n);
    wr16(g_blob + BASE_NODES_OFF + 4u, 0u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_NODES_OFF + 4u, 2u);
    fix_crc(g_blob, n);
    wr16(g_blob + BASE_NODES_OFF + 4u, 3u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_NODES_OFF + 4u, 2u);
    fix_crc(g_blob, n);

    /* -5: leaf with nonzero children. */
    wr16(g_blob + BASE_NODES_OFF + 12u + 2u, 1u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_NODES_OFF + 12u + 2u, 0u);
    fix_crc(g_blob, n);
    wr16(g_blob + BASE_NODES_OFF + 12u + 4u, 1u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_NODES_OFF + 12u + 4u, 0u);
    fix_crc(g_blob, n);

    /* -5: node reserved field nonzero. */
    wr16(g_blob + BASE_NODES_OFF + 6u, 1u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_NODES_OFF + 6u, 0u);
    fix_crc(g_blob, n);
    wr16(g_blob + BASE_NODES_OFF + 12u + 6u, 1u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_NODES_OFF + 12u + 6u, 0u);
    fix_crc(g_blob, n);

    /* -5: 0xFFFE is not a leaf marker and is not a valid feature. */
    wr16(g_blob + BASE_NODES_OFF + 0u, 0xFFFEu);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_NODES_OFF + 0u, 0u);
    fix_crc(g_blob, n);

    /* -4 precedes -5. */
    wr16(g_blob + BASE_ROOTS_OFF, 3u);
    EXPECT(rg_tree_check(g_blob, n) == -4);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == -5);
    wr16(g_blob + BASE_ROOTS_OFF, 0u);
    fix_crc(g_blob, n);
    EXPECT(rg_tree_check(g_blob, n) == 0);
}

static void
test_eval_errors(void)
{
    size_t n = make_base(g_blob);
    int32_t feat[1];
    int32_t out;

    feat[0] = 5;
    out = 0;
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == 0);
    EXPECT(out == 7);
    feat[0] = 6;
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == 0);
    EXPECT(out == 9);
    feat[0] = 5;

    /* nfeat mismatch. */
    out = 123;
    EXPECT(rg_tree_eval(g_blob, n, feat, 0u, &out) == -3);
    EXPECT(out == 123);
    EXPECT(rg_tree_eval(g_blob, n, feat, 2u, &out) == -3);
    EXPECT(out == 123);

    /* NULL / short blob. */
    out = 123;
    EXPECT(rg_tree_eval(NULL, n, feat, 1u, &out) == -1);
    EXPECT(out == 123);
    EXPECT(rg_tree_eval(g_blob, 0u, feat, 1u, &out) == -1);
    EXPECT(out == 123);
    EXPECT(rg_tree_eval(g_blob, 19u, feat, 1u, &out) == -1);
    EXPECT(out == 123);
    EXPECT(rg_tree_eval(g_blob, n - 1u, feat, 1u, &out) == -3);
    EXPECT(out == 123);

    /* NULL output pointer. */
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, NULL) == -1);

    /* NULL feature pointer: only rejected once nfeat matches. */
    out = 123;
    EXPECT(rg_tree_eval(g_blob, n, NULL, 1u, &out) == -1);
    EXPECT(out == 123);
    EXPECT(rg_tree_eval(g_blob, n, NULL, 0u, &out) == -3);
    EXPECT(out == 123);

    /* Bad magic. */
    g_blob[0] = (uint8_t)'X';
    out = 123;
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == -2);
    EXPECT(out == 123);
    g_blob[0] = (uint8_t)'R';

    /* Structurally unsafe blob is rejected even without rg_tree_check. */
    wr16(g_blob + BASE_ROOTS_OFF, 9u);
    fix_crc(g_blob, n);
    out = 123;
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == -5);
    EXPECT(out == 123);
    wr16(g_blob + BASE_ROOTS_OFF, 0u);
    fix_crc(g_blob, n);

    /*
     * CRC is an integrity check, not a structural bounds check, so eval
     * (which is specified to run the structural checks) still evaluates a
     * structurally sound image with a stale CRC.
     */
    g_blob[n - 1u] = (uint8_t)(g_blob[n - 1u] ^ 1u);
    out = 0;
    EXPECT(rg_tree_check(g_blob, n) == -4);
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == 0);
    EXPECT(out == 7);
    g_blob[n - 1u] = (uint8_t)(g_blob[n - 1u] ^ 1u);
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == 0);
}

static void
test_eval_validates_all_nodes(void)
{
    Build b;
    int32_t feat[1];
    int32_t out = 0;
    size_t n;

    /* Node 2 is unreachable from the root but structurally invalid. */
    build_init(&b, g_blob, 1u, 1u, 3u, 0);
    build_root(&b, 0u, 0u);
    build_node(&b, 0u, 0xFFFFu, 0u, 0u, 0u, 5);
    build_node(&b, 1u, 0xFFFFu, 0u, 0u, 0u, 6);
    build_node(&b, 2u, 0u, 0u, 1u, 0u, 0);
    n = build_finish(&b);

    feat[0] = 0;
    EXPECT(rg_tree_check(g_blob, n) == -5);
    EXPECT(rg_tree_eval(g_blob, n, feat, 1u, &out) == -5);
}

static void
test_max_counts(void)
{
    Build b;
    int32_t feat[RG_TREE_FEATURES_MAX];
    int32_t out = 0;
    size_t n;
    uint32_t i;

    for (i = 0; i < (uint32_t)RG_TREE_FEATURES_MAX; ++i) {
        feat[i] = 0;
    }

    build_init(&b, g_blob, RG_TREE_FEATURES_MAX, 512u, 65535u, -7);
    for (i = 0; i < 512u; ++i) {
        build_root(&b, i, 0u);
    }
    for (i = 0; i < 65535u; ++i) {
        build_node(&b, i, 0xFFFFu, 0u, 0u, 0u, 1);
    }
    n = build_finish(&b);

    EXPECT(n == 20u + 512u * 2u + 65535u * 12u + 4u);
    EXPECT(rg_tree_check(g_blob, n) == 0);
    EXPECT(rg_tree_eval(g_blob, n, feat, RG_TREE_FEATURES_MAX, &out) == 0);
    EXPECT(out == -7 + 512);
}

static void
test_truncation_and_mutation(void)
{
    size_t n = make_base(g_blob);
    int32_t feat[1];
    int32_t out;
    size_t i;

    feat[0] = 5;

    /* Every proper prefix must be rejected without touching out. */
    for (i = 0; i < n; ++i) {
        out = (int32_t)0x12345678;
        EXPECT(rg_tree_check(g_blob, i) < 0);
        EXPECT(rg_tree_eval(g_blob, i, feat, 1u, &out) < 0);
        EXPECT(out == (int32_t)0x12345678);
    }

    /* Single-bit corruption must never crash or yield an invalid code. */
    for (i = 0; i < n; ++i) {
        uint8_t saved = g_blob[i];
        int rc;

        g_blob[i] = (uint8_t)(saved ^ 1u);
        rc = rg_tree_check(g_blob, n);
        EXPECT(rc <= 0 && rc >= -5);

        out = (int32_t)0x12345678;
        rc = rg_tree_eval(g_blob, n, feat, 1u, &out);
        EXPECT(rc <= 0 && rc >= -5);
        if (rc != 0) {
            EXPECT(out == (int32_t)0x12345678);
        }
        g_blob[i] = saved;
    }
    EXPECT(rg_tree_check(g_blob, n) == 0);
}

int
main(void)
{
    test_crc_known_vector();
    test_valid_minimal();
    test_split_multi();
    test_saturation();
    test_bad_child_order();
    test_check_errors();
    test_eval_errors();
    test_eval_validates_all_nodes();
    test_max_counts();
    test_truncation_and_mutation();

    if (g_failures != 0) {
        (void)fprintf(stderr, "%d test(s) failed\n", g_failures);
        return 1;
    }
    (void)printf("all tests passed\n");
    return 0;
}