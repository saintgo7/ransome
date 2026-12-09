#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "rg_window.h"

static int g_failures = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, #cond); \
        g_failures++; \
    } \
} while (0)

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

/* ------------------------------------------------------------------ */
/* Reference model: 64-bit true time, fixed origin, same window rules. */
/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t bucket[60];
    uint64_t origin;
    uint64_t head;
    uint8_t started;
} ref_window;

static void
ref_init(ref_window *r)
{
    (void)memset(r, 0, sizeof(*r));
}

static uint32_t
ref_sat_add(uint32_t a, uint32_t b)
{
    if (UINT32_MAX - a < b) {
        return UINT32_MAX;
    }
    return a + b;
}

static uint32_t
ref_index(const ref_window *r, uint64_t t)
{
    int64_t diff = (int64_t)t - (int64_t)r->origin;
    int64_t sec = diff / 1000;
    int64_t m;

    if ((diff < 0) && ((diff % 1000) != 0)) {
        sec -= 1;
    }
    m = sec % 60;
    if (m < 0) {
        m += 60;
    }
    return (uint32_t)m;
}

/* Returns 1 for a 1..5000 ms out-of-order time (state untouched). */
static uint8_t
ref_sync(ref_window *r, uint64_t now)
{
    uint64_t d;

    if (r->started == 0u) {
        r->started = 1u;
        r->origin = now;
        r->head = now;
        return 0u;
    }

    if (now <= r->head) {
        d = r->head - now;
        if (d == 0u) {
            return 0u;
        }
        if (d <= 5000u) {
            return 1u;
        }
        return 2u;
    }

    d = now - r->head;
    if (d >= 60000u) {
        (void)memset(r->bucket, 0, sizeof(r->bucket));
    } else {
        uint64_t sec_old = (r->head - r->origin) / 1000u;
        uint64_t sec_new = (now - r->origin) / 1000u;
        uint64_t a = sec_new - sec_old;

        if (a >= 60u) {
            (void)memset(r->bucket, 0, sizeof(r->bucket));
        } else {
            uint64_t i;

            for (i = 1u; i <= a; ++i) {
                r->bucket[(sec_old + i) % 60u] = 0u;
            }
        }
    }
    r->head = now;
    return 0u;
}

static void
ref_add(ref_window *r, uint64_t now, uint32_t count)
{
    uint8_t s = ref_sync(r, now);
    uint32_t idx;

    if (s == 2u) {
        return;
    }
    if (s == 1u) {
        idx = ref_index(r, now);
    } else {
        idx = ref_index(r, r->head);
    }
    r->bucket[idx] = ref_sat_add(r->bucket[idx], count);
}

static uint32_t
ref_sum(ref_window *r, uint64_t now, uint32_t seconds)
{
    uint32_t s = seconds;
    uint32_t total = 0u;
    uint32_t idx;
    uint32_t j;
    uint32_t i;

    (void)ref_sync(r, now);

    if (s < 1u) {
        s = 1u;
    } else if (s > 60u) {
        s = 60u;
    }

    idx = ref_index(r, r->head);
    j = idx;
    for (i = 0u; i < s; ++i) {
        total = ref_sat_add(total, r->bucket[j]);
        if (total == UINT32_MAX) {
            break;
        }
        if (j == 0u) {
            j = 59u;
        } else {
            --j;
        }
    }
    return total;
}

/* ------------------------------------------------------------------ */
/* Directed tests                                                      */
/* ------------------------------------------------------------------ */

static void
test_init_and_origin(void)
{
    rg_window w;

    rg_window_init(&w);
    CHECK(rg_window_sum(&w, 123456u, 60u) == 0u);
    rg_window_add(&w, 123456u, 7u);
    CHECK(rg_window_sum(&w, 123456u, 1u) == 7u);
    rg_window_add(&w, 124456u, 1u);
    CHECK(rg_window_sum(&w, 124456u, 1u) == 1u);
    CHECK(rg_window_sum(&w, 124456u, 2u) == 8u);
}

static void
test_basic_and_clamp(void)
{
    rg_window w;

    rg_window_init(&w);
    rg_window_add(&w, 1000u, 5u);
    CHECK(rg_window_sum(&w, 1000u, 0u) == 5u);
    CHECK(rg_window_sum(&w, 1000u, 1u) == 5u);
    CHECK(rg_window_sum(&w, 1000u, 60u) == 5u);
    CHECK(rg_window_sum(&w, 1000u, 61u) == 5u);

    rg_window_add(&w, 1000u, 7u);
    CHECK(rg_window_sum(&w, 1000u, 1u) == 12u);

    rg_window_add(&w, 1999u, 1u);
    CHECK(rg_window_sum(&w, 1999u, 1u) == 13u);

    rg_window_add(&w, 2000u, 2u);
    CHECK(rg_window_sum(&w, 2000u, 1u) == 2u);
    CHECK(rg_window_sum(&w, 2000u, 2u) == 15u);
    CHECK(rg_window_sum(&w, 2000u, 3u) == 15u);
    CHECK(rg_window_sum(&w, 2000u, 0xFFFFFFFFu) == 15u);
}

static void
test_sliding(void)
{
    rg_window w;

    rg_window_init(&w);
    rg_window_add(&w, 0u, 1u);
    rg_window_add(&w, 59999u, 2u);
    CHECK(rg_window_sum(&w, 59999u, 60u) == 3u);

    rg_window_add(&w, 60000u, 4u);
    CHECK(rg_window_sum(&w, 60000u, 1u) == 4u);
    CHECK(rg_window_sum(&w, 60000u, 60u) == 6u);

    rg_window_add(&w, 61000u, 8u);
    CHECK(rg_window_sum(&w, 61000u, 1u) == 8u);
    CHECK(rg_window_sum(&w, 61000u, 2u) == 12u);
    CHECK(rg_window_sum(&w, 61000u, 60u) == 14u);

    rg_window_add(&w, 120000u, 16u);
    CHECK(rg_window_sum(&w, 120000u, 1u) == 16u);
    CHECK(rg_window_sum(&w, 120000u, 2u) == 16u);
    CHECK(rg_window_sum(&w, 120000u, 60u) == 24u);
}

static void
test_gaps(void)
{
    rg_window w;

    /* 59.999 s gap: still inside the 60-second window. */
    rg_window_init(&w);
    rg_window_add(&w, 0u, 5u);
    rg_window_add(&w, 59999u, 1u);
    CHECK(rg_window_sum(&w, 59999u, 60u) == 6u);

    /* 60 s gap clears. */
    rg_window_init(&w);
    rg_window_add(&w, 0u, 5u);
    rg_window_add(&w, 60000u, 1u);
    CHECK(rg_window_sum(&w, 60000u, 60u) == 1u);

    rg_window_init(&w);
    rg_window_add(&w, 0u, 5u);
    rg_window_add(&w, 60001u, 1u);
    CHECK(rg_window_sum(&w, 60001u, 60u) == 1u);

    /* 59.999 s gap that crosses 60 second-number boundaries also clears. */
    rg_window_init(&w);
    rg_window_add(&w, 0u, 5u);
    rg_window_add(&w, 1u, 0u);
    rg_window_add(&w, 60000u, 1u);
    CHECK(rg_window_sum(&w, 60000u, 60u) == 1u);

    /* 2^31 ms forward clears (spec upper bound). */
    rg_window_init(&w);
    rg_window_add(&w, 0u, 5u);
    rg_window_add(&w, 0x80000000u, 1u);
    CHECK(rg_window_sum(&w, 0x80000000u, 60u) == 1u);

    /* Beyond 2^31 ms is ambiguous; this implementation treats it as
     * backward, so the old sample neither moves the head nor clears
     * the window. */
    rg_window_init(&w);
    rg_window_add(&w, 0u, 5u);
    rg_window_add(&w, 0x80000001u, 1u);
    CHECK(rg_window_sum(&w, 0x80000001u, 60u) == 5u);
    CHECK(rg_window_sum(&w, 0u, 60u) == 5u);
}

static void
test_out_of_order(void)
{
    rg_window w;

    rg_window_init(&w);
    rg_window_add(&w, 0u, 1u);
    rg_window_add(&w, 10000u, 10u);

    rg_window_add(&w, 9000u, 1u);          /* 1000 ms late */
    CHECK(rg_window_sum(&w, 10000u, 1u) == 10u);
    CHECK(rg_window_sum(&w, 10000u, 2u) == 11u);

    rg_window_add(&w, 5000u, 2u);          /* 5000 ms late */
    CHECK(rg_window_sum(&w, 10000u, 6u) == 13u);
    CHECK(rg_window_sum(&w, 10000u, 60u) == 14u);
    CHECK(rg_window_sum(&w, 10000u, 1u) == 10u);   /* head not moved */

    /* sum with a late time behaves as if called with the latest time. */
    CHECK(rg_window_sum(&w, 9000u, 1u) == 10u);
    CHECK(rg_window_sum(&w, 5000u, 1u) == 10u);
    CHECK(rg_window_sum(&w, 5000u, 6u) == 13u);

    /* 5001 ms late is outside the guaranteed range; this implementation
     * ignores the sample but never lets it clear the window. */
    rg_window_init(&w);
    rg_window_add(&w, 10000u, 10u);
    rg_window_add(&w, 4999u, 1u);
    CHECK(rg_window_sum(&w, 10000u, 60u) == 10u);
    CHECK(rg_window_sum(&w, 4999u, 60u) == 10u);
    rg_window_add(&w, 10000u, 1u);
    CHECK(rg_window_sum(&w, 10000u, 1u) == 11u);
}

static void
test_wrap(void)
{
    rg_window w;
    uint32_t base = 0xFFFFFFFFu - 999u;

    rg_window_init(&w);
    rg_window_add(&w, base, 1u);
    rg_window_add(&w, base + 999u, 2u);          /* 0xFFFFFFFF */
    CHECK(rg_window_sum(&w, base + 999u, 1u) == 3u);

    rg_window_add(&w, base + 1000u, 4u);         /* wraps to 0 */
    rg_window_add(&w, base + 1001u, 8u);         /* 1 */
    CHECK(rg_window_sum(&w, base + 1001u, 1u) == 12u);
    CHECK(rg_window_sum(&w, base + 1001u, 2u) == 15u);

    /* Out-of-order across the wrap: 3 ms older than the newest time. */
    rg_window_add(&w, base + 998u, 16u);         /* 0xFFFFFFFE */
    CHECK(rg_window_sum(&w, base + 1001u, 1u) == 12u);
    CHECK(rg_window_sum(&w, base + 1001u, 2u) == 31u);

    /* sum with a wrapped, late time behaves as the latest time. */
    CHECK(rg_window_sum(&w, base + 998u, 2u) == 31u);

    /* 5000 ms late across the wrap, with the head only 2 s past origin. */
    rg_window_init(&w);
    rg_window_add(&w, base, 1u);
    rg_window_add(&w, base + 2000u, 2u);
    rg_window_add(&w, base - 3000u, 4u);
    CHECK(rg_window_sum(&w, base + 2000u, 60u) == 7u);
    CHECK(rg_window_sum(&w, base - 3000u, 60u) == 7u);
    CHECK(rg_window_sum(&w, base + 2000u, 1u) == 2u);
}

static void
test_saturation(void)
{
    rg_window w;

    rg_window_init(&w);
    rg_window_add(&w, 0u, 0xFFFFFFFFu);
    rg_window_add(&w, 0u, 2u);
    CHECK(rg_window_sum(&w, 0u, 1u) == 0xFFFFFFFFu);

    rg_window_init(&w);
    rg_window_add(&w, 0u, 0xFFFFFFFFu);
    rg_window_add(&w, 1000u, 0xFFFFFFFFu);
    CHECK(rg_window_sum(&w, 1000u, 1u) == 0xFFFFFFFFu);
    CHECK(rg_window_sum(&w, 1000u, 2u) == 0xFFFFFFFFu);

    rg_window_init(&w);
    rg_window_add(&w, 0u, 0x80000000u);
    rg_window_add(&w, 1000u, 0x80000000u);
    CHECK(rg_window_sum(&w, 1000u, 1u) == 0x80000000u);
    CHECK(rg_window_sum(&w, 1000u, 2u) == 0xFFFFFFFFu);

    rg_window_init(&w);
    rg_window_add(&w, 0u, 0xFFFFFFFEu);
    rg_window_add(&w, 0u, 1u);
    CHECK(rg_window_sum(&w, 0u, 1u) == 0xFFFFFFFFu);

    rg_window_init(&w);
    rg_window_add(&w, 0u, 0xFFFFFFFEu);
    rg_window_add(&w, 0u, 2u);
    CHECK(rg_window_sum(&w, 0u, 1u) == 0xFFFFFFFFu);
}

static void
test_sum_advances_window(void)
{
    rg_window w;

    rg_window_init(&w);
    rg_window_add(&w, 0u, 5u);
    CHECK(rg_window_sum(&w, 5000u, 1u) == 0u);
    CHECK(rg_window_sum(&w, 5000u, 6u) == 5u);

    rg_window_add(&w, 5000u, 2u);
    CHECK(rg_window_sum(&w, 5000u, 1u) == 2u);
    CHECK(rg_window_sum(&w, 5000u, 6u) == 7u);
}

/* ------------------------------------------------------------------ */
/* Long-running tests                                                  */
/* ------------------------------------------------------------------ */

static void
test_many_wraps_1s_steps(void)
{
    rg_window w;
    uint32_t now = 0xFFFFFF00u;
    uint64_t total_steps = (UINT64_C(3) * UINT64_C(4294967296)) / UINT64_C(1000);
    uint64_t i;

    rg_window_init(&w);
    for (i = 0u; i < total_steps; ++i) {
        uint32_t got;

        rg_window_add(&w, now, 1u);
        if ((i % 4096u) == 0u) {
            got = rg_window_sum(&w, now, 60u);
            if (i < 60u) {
                if (got != (uint32_t)(i + 1u)) {
                    printf("FAIL 1s-step run at %lu: got %lu\n",
                           (unsigned long)i, (unsigned long)got);
                    g_failures++;
                    return;
                }
            } else if (got != 60u) {
                printf("FAIL 1s-step run at %lu: got %lu\n",
                       (unsigned long)i, (unsigned long)got);
                g_failures++;
                return;
            }
            if (i >= 60u) {
                got = rg_window_sum(&w, now, 1u);
                if (got != 1u) {
                    printf("FAIL 1s-step s=1 at %lu: got %lu\n",
                           (unsigned long)i, (unsigned long)got);
                    g_failures++;
                    return;
                }
            }
        }
        now = now + 1000u;
    }

    if (rg_window_sum(&w, now - 1000u, 60u) != 60u) {
        printf("FAIL 1s-step final sum\n");
        g_failures++;
    }
    if (rg_window_sum(&w, now - 1000u - 5000u, 60u) != 60u) {
        printf("FAIL 1s-step final late sum\n");
        g_failures++;
    }
}

static void
test_two_years_59s_steps(void)
{
    rg_window w;
    uint32_t now = 0x12345678u;
    uint64_t total_steps = UINT64_C(63072000000) / UINT64_C(59000);
    uint64_t i;

    rg_window_init(&w);
    for (i = 0u; i < total_steps; ++i) {
        uint32_t got;
        uint32_t want = (i == 0u) ? 1u : 2u;

        rg_window_add(&w, now, 1u);
        got = rg_window_sum(&w, now, 60u);
        if (got != want) {
            printf("FAIL 59s-step run at %lu: got %lu want %lu\n",
                   (unsigned long)i, (unsigned long)got,
                   (unsigned long)want);
            g_failures++;
            return;
        }
        now = now + 59000u;
    }
}

/* ------------------------------------------------------------------ */
/* Randomized differential test against the 64-bit reference model.    */
/* ------------------------------------------------------------------ */

static void
test_random_differential(void)
{
    rg_window w;
    ref_window r;
    uint32_t rng_state = 0x9E3779B9u;
    uint32_t base = 0xFFFFF000u;
    uint64_t t = 0u;
    uint32_t op;

    rg_window_init(&w);
    ref_init(&r);

    for (op = 0u; op < 200000u; ++op) {
        uint32_t cat = rng_next(&rng_state) % 100u;
        uint64_t delta;
        uint32_t now_raw;
        int backward = 0;

        if (cat < 30u) {
            delta = (uint64_t)(rng_next(&rng_state) % 5001u);
        } else if (cat < 45u) {
            delta = 5001u + (uint64_t)(rng_next(&rng_state) % 60000u);
        } else if (cat < 50u) {
            delta = 60000u + (uint64_t)(rng_next(&rng_state) % 200000u);
        } else if (cat < 52u) {
            delta = UINT64_C(0x80000000);
        } else if (cat < 80u) {
            backward = 1;
            delta = (uint64_t)(rng_next(&rng_state) % 5001u);
        } else {
            delta = 0u;
        }

        if (backward != 0) {
            uint64_t min_t = (r.head > 5000u) ? (r.head - 5000u) : 0u;

            if (t > min_t) {
                if (delta > t - min_t) {
                    delta = t - min_t;
                }
                t -= delta;
            }
        } else {
            t += delta;
        }

        now_raw = base + (uint32_t)t;

        if ((rng_next(&rng_state) & 1u) == 0u) {
            uint32_t count = rng_next(&rng_state);
            uint32_t pick = rng_next(&rng_state) % 4u;

            if (pick == 0u) {
                count = 0xFFFFFFFFu;
            } else if (pick == 1u) {
                count = 0xFFFFFFFEu;
            } else if (pick == 2u) {
                count = 1u;
            }
            rg_window_add(&w, now_raw, count);
            ref_add(&r, t, count);
        } else {
            uint32_t s = rng_next(&rng_state) % 65u;
            uint32_t spick = rng_next(&rng_state) % 8u;
            uint32_t got;
            uint32_t want;

            if (spick == 0u) {
                s = 0u;
            } else if (spick == 1u) {
                s = 1u;
            } else if (spick == 2u) {
                s = 60u;
            } else if (spick == 3u) {
                s = 61u;
            } else if (spick == 4u) {
                s = 0xFFFFFFFFu;
            }

            got = rg_window_sum(&w, now_raw, s);
            want = ref_sum(&r, t, s);
            if (got != want) {
                printf("FAIL random op %lu: now=%lu s=%lu got=%lu want=%lu\n",
                       (unsigned long)op, (unsigned long)now_raw,
                       (unsigned long)s, (unsigned long)got,
                       (unsigned long)want);
                g_failures++;
                return;
            }
        }
    }
}

int
main(void)
{
    test_init_and_origin();
    test_basic_and_clamp();
    test_sliding();
    test_gaps();
    test_out_of_order();
    test_wrap();
    test_saturation();
    test_sum_advances_window();
    test_many_wraps_1s_steps();
    test_two_years_59s_steps();
    test_random_differential();

    if (g_failures != 0) {
        printf("%d test(s) failed\n", g_failures);
        return 1;
    }
    printf("all tests passed\n");
    return 0;
}