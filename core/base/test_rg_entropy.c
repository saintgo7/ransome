/* Tests for rg_entropy.  The reference calculation uses libm; the module
 * under test does not. */

#include "rg_entropy.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

#define BIG_LEN (16u * 1024u * 1024u)
#define TEST_TOL (0.001) /* bits; spec allows 0.01 */

typedef struct {
    int checks;
    int failures;
} test_stats;

static uint8_t big_buf[BIG_LEN];

static uint32_t
rng_next(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void
fill_random(uint8_t *buf, size_t len, uint32_t *state)
{
    size_t i;
    for (i = 0u; i < len; i++) {
        buf[i] = (uint8_t)(rng_next(state) >> 24);
    }
}

/* Independent, straightforward Shannon entropy in bits per byte. */
static double
ref_entropy(const uint8_t *buf, size_t len)
{
    uint64_t counts[256];
    double h = 0.0;
    size_t i;
    unsigned int j;

    if (buf == NULL || len == 0u) {
        return 0.0;
    }
    for (j = 0u; j < 256u; j++) {
        counts[j] = 0u;
    }
    for (i = 0u; i < len; i++) {
        counts[buf[i]]++;
    }
    for (j = 0u; j < 256u; j++) {
        if (counts[j] != 0u) {
            double p = (double)counts[j] / (double)len;
            h -= p * log2(p);
        }
    }
    return h;
}

static void
check_entropy_close(test_stats *st, const uint8_t *buf, size_t len,
                    double tol, const char *what)
{
    uint32_t got = rg_entropy_q16(buf, len);
    double exact = ref_entropy(buf, len);
    double got_bits = (double)got / 65536.0;

    st->checks++;
    if (got > 524288u) {
        printf("FAIL %s len=%lu: result %lu exceeds 524288\n",
               what, (unsigned long)len, (unsigned long)got);
        st->failures++;
        return;
    }
    if (fabs(got_bits - exact) > tol) {
        printf("FAIL %s len=%lu: got %.9f, exact %.9f, err %.9f\n",
               what, (unsigned long)len, got_bits, exact,
               fabs(got_bits - exact));
        st->failures++;
    }
}

static void
check_entropy_exact(test_stats *st, const uint8_t *buf, size_t len,
                    uint32_t want, const char *what)
{
    uint32_t got = rg_entropy_q16(buf, len);

    st->checks++;
    if (got != want) {
        printf("FAIL %s len=%lu: got %lu, want %lu\n",
               what, (unsigned long)len, (unsigned long)got,
               (unsigned long)want);
        st->failures++;
    }
}

static void
test_edge_cases(test_stats *st)
{
    uint8_t b[4];

    b[0] = 0u;
    b[1] = 0u;
    b[2] = 0u;
    b[3] = 0u;

    check_entropy_exact(st, NULL, 0u, 0u, "NULL buf, len 0");
    check_entropy_exact(st, NULL, 123u, 0u, "NULL buf, len 123");
    check_entropy_exact(st, b, 0u, 0u, "len 0");
    check_entropy_exact(st, b, 1u, 0u, "one zero byte");
    b[0] = 0x42u;
    check_entropy_exact(st, b, 1u, 0u, "one 0x42 byte");
}

static void
test_repeated(test_stats *st)
{
    static const size_t lens[] = {
        1u, 2u, 3u, 7u, 15u, 16u, 31u, 255u, 256u, 257u, 1023u,
        4096u, 65535u, 65536u, 65537u, 1000000u, BIG_LEN
    };
    size_t k;

    for (k = 0u; k < sizeof(lens) / sizeof(lens[0]); k++) {
        memset(big_buf, 0xA5, lens[k]);
        check_entropy_exact(st, big_buf, lens[k], 0u, "repeated byte");
    }
}

static void
test_known_distributions(test_stats *st)
{
    uint8_t b2[2];
    uint8_t b4[4];
    size_t i;

    b2[0] = 0u;
    b2[1] = 1u;
    check_entropy_exact(st, b2, 2u, 65536u, "{0,1}");

    b4[0] = 0u;
    b4[1] = 1u;
    b4[2] = 2u;
    b4[3] = 3u;
    check_entropy_exact(st, b4, 4u, 131072u, "{0,1,2,3}");

    b4[0] = 0u;
    b4[1] = 0u;
    b4[2] = 1u;
    b4[3] = 1u;
    check_entropy_exact(st, b4, 4u, 65536u, "{0,0,1,1}");

    b4[0] = 0u;
    b4[1] = 0u;
    b4[2] = 0u;
    b4[3] = 1u;
    check_entropy_close(st, b4, 4u, TEST_TOL, "{0,0,0,1}");

    /* 256 equally likely symbols: exactly 8 bits. */
    for (i = 0u; i < 256u; i++) {
        big_buf[i] = (uint8_t)i;
    }
    check_entropy_exact(st, big_buf, 256u, 524288u, "uniform 256");

    /* 65536 bytes, each symbol exactly 256 times: exactly 8 bits. */
    for (i = 0u; i < 65536u; i++) {
        big_buf[i] = (uint8_t)(i & 255u);
    }
    check_entropy_exact(st, big_buf, 65536u, 524288u, "uniform 65536");

    /* 16 MiB, each symbol exactly 65536 times: exactly 8 bits. */
    for (i = 0u; i < (size_t)BIG_LEN; i++) {
        big_buf[i] = (uint8_t)(i & 255u);
    }
    check_entropy_exact(st, big_buf, BIG_LEN, 524288u, "uniform 16 MiB");

    /* 257 bytes: symbol 0 appears twice, 1..255 once. */
    for (i = 0u; i < 257u; i++) {
        big_buf[i] = (uint8_t)(i & 255u);
    }
    check_entropy_close(st, big_buf, 257u, TEST_TOL, "near-uniform 257");

    /*
     * 16 MiB almost uniform: one byte changed, so the exact value is
     * a hair below 8 bits.  The result must still not exceed 524288.
     */
    for (i = 0u; i < (size_t)BIG_LEN; i++) {
        big_buf[i] = (uint8_t)(i & 255u);
    }
    big_buf[0] = 1u;
    check_entropy_close(st, big_buf, BIG_LEN, TEST_TOL,
                        "near-uniform 16 MiB");
}

static void
test_random_small(test_stats *st, uint32_t *state)
{
    size_t len;

    for (len = 1u; len <= 4096u; len++) {
        fill_random(big_buf, len, state);
        check_entropy_close(st, big_buf, len, TEST_TOL, "random small");
    }
}

static void
test_skewed(test_stats *st, uint32_t *state)
{
    size_t len;
    size_t i;

    /* Mostly zeros with occasional random bytes. */
    for (len = 1u; len <= 2048u; len++) {
        for (i = 0u; i < len; i++) {
            uint32_t r = rng_next(state);
            if ((r & 15u) == 0u) {
                big_buf[i] = (uint8_t)(r >> 16);
            } else {
                big_buf[i] = 0u;
            }
        }
        check_entropy_close(st, big_buf, len, TEST_TOL, "skewed");
    }

    /* Two-symbol distributions with every split. */
    for (len = 1u; len <= 4096u; len++) {
        size_t ones = len / 3u;
        for (i = 0u; i < len; i++) {
            big_buf[i] = (uint8_t)((i < ones) ? 1u : 0u);
        }
        check_entropy_close(st, big_buf, len, TEST_TOL, "two-symbol");
    }
}

static void
test_large(test_stats *st, uint32_t *state)
{
    static const size_t lens[] = {
        65535u, 65536u, 65537u, 131072u, 1000000u, 1048576u, BIG_LEN
    };
    size_t k;

    for (k = 0u; k < sizeof(lens) / sizeof(lens[0]); k++) {
        fill_random(big_buf, lens[k], state);
        check_entropy_close(st, big_buf, lens[k], TEST_TOL, "random large");
    }
}

static void
check_plan(test_stats *st, uint64_t file_size)
{
    uint64_t off[8];
    uint32_t len[8];
    uint64_t total;
    uint64_t min_gap;
    uint64_t max_gap;
    int n;
    int i;

    st->checks++;
    n = rg_sample_plan(file_size, off, len);

    if (file_size == 0u) {
        if (n != 0) {
            printf("FAIL plan size 0: count %d\n", n);
            st->failures++;
        }
        return;
    }

    if (file_size <= 65536u) {
        if (n != 1 || off[0] != 0u || (uint64_t)len[0] != file_size) {
            printf("FAIL plan size %llu: n=%d off0=%llu len0=%lu\n",
                   (unsigned long long)file_size, n,
                   (unsigned long long)off[0], (unsigned long)len[0]);
            st->failures++;
        }
        return;
    }

    if (n != 8) {
        printf("FAIL plan size %llu: count %d, want 8\n",
               (unsigned long long)file_size, n);
        st->failures++;
        return;
    }

    total = 0u;
    for (i = 0; i < 8; i++) {
        if (len[i] != 8192u) {
            printf("FAIL plan size %llu: len[%d]=%lu, want 8192\n",
                   (unsigned long long)file_size, i,
                   (unsigned long)len[i]);
            st->failures++;
            return;
        }
        total += len[i];
    }
    if (total > 65536u) {
        printf("FAIL plan size %llu: total %llu > 65536\n",
               (unsigned long long)file_size,
               (unsigned long long)total);
        st->failures++;
    }
    if (off[0] != 0u) {
        printf("FAIL plan size %llu: first offset %llu != 0\n",
               (unsigned long long)file_size,
               (unsigned long long)off[0]);
        st->failures++;
    }
    if (off[7] + (uint64_t)len[7] != file_size) {
        printf("FAIL plan size %llu: last end %llu\n",
               (unsigned long long)file_size,
               (unsigned long long)(off[7] + (uint64_t)len[7]));
        st->failures++;
    }
    for (i = 0; i < 8; i++) {
        if (len[i] == 0u || off[i] >= file_size ||
            (uint64_t)len[i] > file_size - off[i]) {
            printf("FAIL plan size %llu: segment %d out of range\n",
                   (unsigned long long)file_size, i);
            st->failures++;
        }
    }
    for (i = 1; i < 8; i++) {
        if (off[i] < off[i - 1] + (uint64_t)len[i - 1]) {
            printf("FAIL plan size %llu: segments %d/%d overlap\n",
                   (unsigned long long)file_size, i - 1, i);
            st->failures++;
        }
    }

    min_gap = UINT64_MAX;
    max_gap = 0u;
    for (i = 0; i < 7; i++) {
        uint64_t gap = off[i + 1] - (off[i] + (uint64_t)len[i]);
        if (gap < min_gap) {
            min_gap = gap;
        }
        if (gap > max_gap) {
            max_gap = gap;
        }
    }
    if (max_gap - min_gap > 1u) {
        printf("FAIL plan size %llu: gaps differ by %llu\n",
               (unsigned long long)file_size,
               (unsigned long long)(max_gap - min_gap));
        st->failures++;
    }
}

static void
test_sample_plan(test_stats *st, uint32_t *state)
{
    static const uint64_t special[] = {
        0u, 1u, 2u, 4096u, 65535u, 65536u, 65537u, 65538u, 65542u,
        65543u, 65544u, 65545u, 65550u, 100000u, 1048576u,
        (uint64_t)4294967295u, (uint64_t)4294967296u,
        (uint64_t)4294967297u, (uint64_t)INT64_MAX, (uint64_t)UINT64_MAX
    };
    uint64_t fs;
    unsigned int k;

    for (k = 0u; k < sizeof(special) / sizeof(special[0]); k++) {
        check_plan(st, special[k]);
    }
    for (fs = 0u; fs <= 65536u; fs++) {
        check_plan(st, fs);
    }
    for (fs = 65537u; fs <= 65536u + 2000u; fs++) {
        check_plan(st, fs);
    }
    for (k = 0u; k < 5000u; k++) {
        uint64_t r = ((uint64_t)rng_next(state) << 32) |
                     (uint64_t)rng_next(state);
        r |= (uint64_t)1u << 20; /* force > 65536 */
        check_plan(st, r);
    }

    /* NULL output arrays are rejected safely. */
    st->checks++;
    if (rg_sample_plan(100u, NULL, NULL) != 0) {
        printf("FAIL plan: NULL outputs not rejected\n");
        st->failures++;
    }
}

int
main(void)
{
    test_stats st;
    uint32_t state = 0x9E3779B9u;

    st.checks = 0;
    st.failures = 0;

    test_edge_cases(&st);
    test_repeated(&st);
    test_known_distributions(&st);
    test_random_small(&st, &state);
    test_skewed(&st, &state);
    test_large(&st, &state);
    test_sample_plan(&st, &state);

    if (st.failures != 0) {
        printf("%d of %d checks failed\n", st.failures, st.checks);
        return 1;
    }
    printf("all %d checks passed\n", st.checks);
    return 0;
}