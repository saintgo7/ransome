/*
 * rg_entropy - integer-only Shannon entropy and file sampling plan.
 *
 * Entropy is computed as
 *
 *   H = log2(len) - (1/len) * sum(c * log2(c))
 *
 * where c ranges over the non-zero byte counts.  All logarithms are
 * evaluated in Q16.16 fixed point with a 257-entry table and linear
 * interpolation.  This file uses integer arithmetic only.
 */

#include "rg_entropy.h"

#include <string.h>

#define RG_Q16_ONE            (65536u)             /* 1 in Q16.16          */
#define RG_ENTROPY_MAX_Q16    (8u * RG_Q16_ONE)    /* 8 bits per byte      */

#define RG_LOG2_TABLE_BITS    (8u)
#define RG_LOG2_TABLE_SIZE    (1u << RG_LOG2_TABLE_BITS)
#define RG_M_FRAC_BITS        (30u)                /* fractional bits of m */
#define RG_M_ONE              (1u << RG_M_FRAC_BITS)
#define RG_INTERP_BITS        (RG_M_FRAC_BITS - RG_LOG2_TABLE_BITS)
#define RG_INTERP_MASK        ((1u << RG_INTERP_BITS) - 1u)

/*
 * rg_log2_table[i] = round(log2(1 + i/256) * 65536) for i = 0..256.
 * The last entry is exactly log2(2) = 1, used as the interpolation
 * endpoint for the final interval.
 */
static const uint32_t rg_log2_table[RG_LOG2_TABLE_SIZE + 1u] = {
       0u,    369u,    736u,   1102u,   1466u,   1829u,   2190u,   2551u,
    2909u,   3267u,   3623u,   3978u,   4331u,   4683u,   5034u,   5384u,
    5732u,   6079u,   6425u,   6769u,   7112u,   7454u,   7795u,   8134u,
    8473u,   8810u,   9146u,   9480u,   9814u,  10146u,  10477u,  10807u,
   11136u,  11464u,  11791u,  12116u,  12440u,  12764u,  13086u,  13407u,
   13727u,  14046u,  14363u,  14680u,  14996u,  15310u,  15624u,  15937u,
   16248u,  16559u,  16868u,  17177u,  17484u,  17791u,  18096u,  18401u,
   18704u,  19007u,  19308u,  19609u,  19909u,  20207u,  20505u,  20802u,
   21098u,  21393u,  21687u,  21980u,  22272u,  22564u,  22854u,  23144u,
   23433u,  23720u,  24007u,  24293u,  24579u,  24863u,  25146u,  25429u,
   25711u,  25992u,  26272u,  26551u,  26830u,  27108u,  27384u,  27660u,
   27936u,  28210u,  28484u,  28757u,  29029u,  29300u,  29571u,  29840u,
   30109u,  30378u,  30645u,  30912u,  31178u,  31443u,  31707u,  31971u,
   32234u,  32496u,  32758u,  33019u,  33279u,  33538u,  33797u,  34055u,
   34312u,  34569u,  34825u,  35080u,  35334u,  35588u,  35841u,  36094u,
   36346u,  36597u,  36847u,  37097u,  37346u,  37595u,  37842u,  38090u,
   38336u,  38582u,  38827u,  39072u,  39316u,  39559u,  39802u,  40044u,
   40286u,  40527u,  40767u,  41006u,  41246u,  41484u,  41722u,  41959u,
   42196u,  42432u,  42667u,  42902u,  43137u,  43370u,  43603u,  43836u,
   44068u,  44300u,  44530u,  44761u,  44990u,  45220u,  45448u,  45676u,
   45904u,  46131u,  46357u,  46583u,  46809u,  47034u,  47258u,  47482u,
   47705u,  47928u,  48150u,  48372u,  48593u,  48813u,  49034u,  49253u,
   49472u,  49691u,  49909u,  50127u,  50344u,  50560u,  50776u,  50992u,
   51207u,  51422u,  51636u,  51850u,  52063u,  52276u,  52488u,  52700u,
   52911u,  53122u,  53332u,  53542u,  53751u,  53960u,  54169u,  54377u,
   54584u,  54791u,  54998u,  55204u,  55410u,  55615u,  55820u,  56025u,
   56229u,  56432u,  56635u,  56838u,  57040u,  57242u,  57443u,  57644u,
   57845u,  58045u,  58245u,  58444u,  58643u,  58841u,  59039u,  59237u,
   59434u,  59631u,  59827u,  60023u,  60219u,  60414u,  60609u,  60803u,
   60997u,  61190u,  61384u,  61576u,  61769u,  61961u,  62152u,  62343u,
   62534u,  62725u,  62915u,  63104u,  63294u,  63483u,  63671u,  63859u,
   64047u,  64234u,  64421u,  64608u,  64794u,  64980u,  65166u,  65351u,
   65536u
};

/*
 * Return log2(x) in Q16.16 for x >= 1.  The result is monotone
 * non-decreasing in x, which keeps the entropy expression below
 * non-negative without a separate clamp.
 */
static uint32_t
rg_log2_q16(uint64_t x)
{
    uint64_t v;
    uint32_t e;
    uint32_t m_q30;
    uint32_t t;
    uint32_t idx;
    uint32_t frac;
    uint32_t delta;
    uint64_t adj;

    if (x == 0u) {
        return 0u; /* not used; keeps the helper total */
    }

    /* e = floor(log2(x)) */
    e = 0u;
    v = x;
    while (v > 1u) {
        v >>= 1;
        e++;
    }

    /* m_q30 = x / 2^e with 30 fractional bits, in [2^30, 2^31). */
    if (e < RG_M_FRAC_BITS) {
        m_q30 = (uint32_t)(x << (RG_M_FRAC_BITS - e));
    } else {
        m_q30 = (uint32_t)(x >> (e - RG_M_FRAC_BITS));
    }

    t = m_q30 - RG_M_ONE;              /* fractional part, Q30 */
    idx = t >> RG_INTERP_BITS;         /* 0..255 */
    frac = t & RG_INTERP_MASK;

    delta = rg_log2_table[idx + 1u] - rg_log2_table[idx];
    adj = (uint64_t)delta * (uint64_t)frac;
    adj += (uint64_t)1u << (RG_INTERP_BITS - 1u); /* round to nearest */

    return (e << 16) + rg_log2_table[idx] + (uint32_t)(adj >> RG_INTERP_BITS);
}

uint32_t
rg_entropy_q16(const uint8_t *buf, size_t len)
{
    uint64_t counts[256];
    uint64_t total;
    uint64_t s;
    uint32_t log_len;
    uint32_t h;
    size_t i;
    unsigned int j;

    if (buf == NULL || len == 0u) {
        return 0u;
    }

    memset(counts, 0, sizeof(counts));
    for (i = 0u; i < len; i++) {
        counts[buf[i]]++;
    }

    total = (uint64_t)len;
    log_len = rg_log2_q16(total);

    s = 0u;
    for (j = 0u; j < 256u; j++) {
        if (counts[j] != 0u) {
            s += counts[j] * (uint64_t)rg_log2_q16(counts[j]);
        }
    }

    /* H = log2(len) - S/len, with S in Q16.16; round the division. */
    h = log_len - (uint32_t)((s + total / 2u) / total);

    if (h > RG_ENTROPY_MAX_Q16) {
        h = RG_ENTROPY_MAX_Q16;
    }
    return h;
}

int
rg_sample_plan(uint64_t file_size, uint64_t off[8], uint32_t len[8])
{
    uint64_t total_gap;
    uint64_t base_gap;
    uint64_t pos;
    uint32_t extra;
    uint32_t i;

    if (off == NULL || len == NULL) {
        return 0;
    }
    if (file_size == 0u) {
        return 0;
    }
    if (file_size <= 65536u) {
        off[0] = 0u;
        len[0] = (uint32_t)file_size;
        return 1;
    }

    /*
     * Eight 8192-byte segments cover 65536 bytes; the remaining
     * file_size - 65536 bytes are spread over the seven gaps as
     * evenly as possible (each gap is base_gap or base_gap + 1).
     */
    total_gap = file_size - 65536u;
    base_gap = total_gap / 7u;
    extra = (uint32_t)(total_gap % 7u);

    pos = 0u;
    for (i = 0u; i < 8u; i++) {
        off[i] = pos;
        len[i] = 8192u;
        if (i < 7u) {
            uint64_t gap = base_gap;
            if (i < extra) {
                gap++;
            }
            pos += 8192u + gap;
        }
    }

    return 8;
}