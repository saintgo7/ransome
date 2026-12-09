/*
 * rg_window - 60 one-second buckets, wrap-safe against GetTickCount().
 *
 * Field meanings:
 *   bucket[i] : saturated count for absolute second i (mod 60).
 *   head_ms   : raw 32-bit millisecond timestamp of the newest time seen.
 *   head_sec  : milliseconds from the (re-based) origin to head_ms.
 *               Always kept in [0, 59999].  The origin is only ever moved
 *               by whole multiples of 60000 ms, so the 1-second grid and
 *               the bucket numbering stay identical to the origin fixed
 *               by the first call.
 *   started   : 0 until the first add/sum call fixes the origin.
 *
 * All elapsed-time arithmetic is unsigned 32-bit, so a single GetTickCount
 * wrap (2^32 ms) is handled naturally.  Re-basing head_sec every call keeps
 * the module correct for arbitrarily long uptimes without 64-bit time.
 */

#include "rg_window.h"

#include <stddef.h>
#include <string.h>

#define RG_BUCKET_COUNT  60u
#define RG_CYCLE_MS      60000u
#define RG_MAX_BACK_MS   5000u
#define RG_CLEAR_GAP_MS  60000u
#define RG_HALF_RANGE    0x80000000u

#define RG_SYNC_CURRENT  0u
#define RG_SYNC_PAST     1u
#define RG_SYNC_STALE    2u

static uint32_t
rg_sat_add(uint32_t a, uint32_t b)
{
    if (UINT32_MAX - a < b) {
        return UINT32_MAX;
    }
    return a + b;
}

/*
 * Bring the window up to date with now_ms.
 *
 * Returns RG_SYNC_PAST (leaving all state untouched) when now_ms is 1..5000 ms
 * older than the newest time seen, and RG_SYNC_STALE (also untouched) when it
 * is older still.  Otherwise the window is slid forward, clearing it when the
 * second number advances by 60 or more, and RG_SYNC_CURRENT is returned.
 *
 * A delta above 2^31 ms is treated as backward: the spec only defines
 * forward gaps up to 2^31 ms, and treating a stale timestamp as a huge
 * forward gap would let one old sample erase the whole window.
 */
static uint8_t
rg_window_sync(rg_window *w, uint32_t now_ms)
{
    uint32_t d;

    if (w->started == 0u) {
        w->started = 1u;
        w->head_ms = now_ms;
        w->head_sec = 0u;
        return RG_SYNC_CURRENT;
    }

    d = now_ms - w->head_ms;

    if (d > RG_HALF_RANGE) {
        uint32_t back = 0u - d;

        if (back <= RG_MAX_BACK_MS) {
            return RG_SYNC_PAST;
        }
        return RG_SYNC_STALE;
    }

    if (d >= RG_CLEAR_GAP_MS) {
        (void)memset(w->bucket, 0, sizeof(w->bucket));
        w->head_sec = (w->head_sec + (d % RG_CYCLE_MS)) % RG_CYCLE_MS;
    } else {
        uint32_t t_new = w->head_sec + d;
        uint32_t sec_old = w->head_sec / 1000u;
        uint32_t sec_new = t_new / 1000u;
        uint32_t advanced = sec_new - sec_old;

        if (advanced >= RG_BUCKET_COUNT) {
            (void)memset(w->bucket, 0, sizeof(w->bucket));
        } else {
            uint32_t i;

            for (i = 1u; i <= advanced; ++i) {
                w->bucket[(sec_old + i) % RG_BUCKET_COUNT] = 0u;
            }
        }
        w->head_sec = t_new % RG_CYCLE_MS;
    }

    w->head_ms = now_ms;
    return RG_SYNC_CURRENT;
}

void
rg_window_init(rg_window *w)
{
    (void)memset(w, 0, sizeof(*w));
}

void
rg_window_add(rg_window *w, uint32_t now_ms, uint32_t count)
{
    uint8_t sync = rg_window_sync(w, now_ms);
    uint32_t idx;

    if (sync == RG_SYNC_STALE) {
        return;
    }

    if (sync == RG_SYNC_PAST) {
        uint32_t back = w->head_ms - now_ms;
        uint32_t v = w->head_sec + RG_CYCLE_MS - back;

        idx = (v / 1000u) % RG_BUCKET_COUNT;
    } else {
        idx = w->head_sec / 1000u;
    }

    w->bucket[idx] = rg_sat_add(w->bucket[idx], count);
}

uint32_t
rg_window_sum(rg_window *w, uint32_t now_ms, uint32_t seconds)
{
    uint32_t s = seconds;
    uint32_t idx;
    uint32_t total = 0u;
    uint32_t i;
    uint32_t j;

    (void)rg_window_sync(w, now_ms);

    if (s < 1u) {
        s = 1u;
    } else if (s > RG_BUCKET_COUNT) {
        s = RG_BUCKET_COUNT;
    }

    idx = w->head_sec / 1000u;
    j = idx;
    for (i = 0u; i < s; ++i) {
        total = rg_sat_add(total, w->bucket[j]);
        if (total == UINT32_MAX) {
            break;
        }
        if (j == 0u) {
            j = RG_BUCKET_COUNT - 1u;
        } else {
            --j;
        }
    }

    return total;
}