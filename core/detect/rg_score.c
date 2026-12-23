#include "rg_score.h"

#include <string.h>

/* 증거 가족과 점수. 계약 C2b 의 표를 그대로 옮긴다. */
enum {
  RG_F1_CAP = 60,
  RG_F1_MM60_T1 = 1,   RG_F1_MM60_S1 = 15,
  RG_F1_MM60_T2 = 3,   RG_F1_MM60_S2 = 35,
  RG_F1_MM60_T3 = 8,   RG_F1_MM60_S3 = 50,
  RG_F1_MM600_T = 5,   RG_F1_MM600_S = 40,
  RG_F1_MMD24_T1 = 3,  RG_F1_MMD24_S1 = 30,
  RG_F1_MMD24_T2 = 10, RG_F1_MMD24_S2 = 60,
  RG_F1_HI60_T1 = 3,   RG_F1_HI60_S1 = 30,
  RG_F1_HI60_T2 = 8,   RG_F1_HI60_S2 = 45,
  RG_F1_HID24_T1 = 3,  RG_F1_HID24_S1 = 30,
  RG_F1_HID24_T2 = 10, RG_F1_HID24_S2 = 60,
  RG_F1_TAIL_T = 5,    RG_F1_TAIL_S = 25
};

enum {
  RG_F2_CAP = 55,
  RG_F2_HIT_T1 = 1, RG_F2_HIT_S1 = 45,
  RG_F2_HIT_T2 = 2, RG_F2_HIT_S2 = 55,
  RG_F2_DEL_T = 1,  RG_F2_DEL_S = 10
};

enum {
  RG_F3_NOTE_T = 70,
  RG_F3_DIRS_T = 3,
  RG_F3_BOTH_S = 50,
  RG_F3_NOTE_S = 30,
  RG_F3_DIRS_S = 25
};

enum {
  RG_F4_CAP = 40,
  RG_F4_DBL_T1 = 5,  RG_F4_DBL_S1 = 25,
  RG_F4_DBL_T2 = 20, RG_F4_DBL_S2 = 40,
  RG_F4_NEW_T1 = 5,  RG_F4_NEW_S1 = 25,
  RG_F4_NEW_T2 = 20, RG_F4_NEW_S2 = 40, RG_F4_PRE = 5,
  RG_F4_REN_T = 5,   RG_F4_REN_S = 30,
  RG_F4_CDP_T = 5,   RG_F4_CDP_S = 30
};

enum {
  RG_F5_INHIBIT_T = 1, RG_F5_INHIBIT_S = 40
};

enum {
  RG_F6_MOD_T = 30,
  RG_F6_DIRS_T = 3,
  RG_F6_PRE_PERM_T = 500,
  RG_F6_FAST_S = 20,
  RG_F6_OVERFLOW_T = 1,
  RG_F6_PRE_T = 10,
  RG_F6_SLOW_S = 10
};

enum {
  RG_F7_AGE_T = 600,
  RG_F7_WR_T = 256,
  RG_F7_SUSP_S = 15,
  RG_F7_SCRIPT_T = 1,
  RG_F7_MOD_T = 30,
  RG_F7_SCRIPT_S = 10
};

enum {
  RG_F8_LLM_T = 1, RG_F8_LLM_S = 5
};

enum {
  RG_F9_Q16_T1 = 0,
  RG_F9_Q16_S1 = 10,
  RG_F9_Q16_T2 = 90852,
  RG_F9_Q16_S2 = 20,
  RG_F9_Q16_T3 = 192967,
  RG_F9_Q16_S3 = 30
};

enum {
  RG_ACK_SUPPRESS_S = 1800,
  RG_STRONG_MIN = 25,
  RG_LEVEL3_TOTAL = 100,
  RG_LEVEL3_STRONG = 2,
  RG_LEVEL2_TOTAL = 60,
  RG_LEVEL2_STRONG = 1,
  RG_LEVEL1_TOTAL = 25,
  RG_HOLD_MS = 600000
};

static int32_t max_i32(int32_t a, int32_t b) {
  return a > b ? a : b;
}

static int32_t family1(const int32_t *feat) {
  int32_t v = 0;

  if (feat[9] >= RG_F1_MM60_T3) v = RG_F1_MM60_S3;
  else if (feat[9] >= RG_F1_MM60_T2) v = RG_F1_MM60_S2;
  else if (feat[9] >= RG_F1_MM60_T1) v = RG_F1_MM60_S1;

  if (feat[10] >= RG_F1_MM600_T) v = max_i32(v, RG_F1_MM600_S);

  if (feat[11] >= RG_F1_MMD24_T2) v = max_i32(v, RG_F1_MMD24_S2);
  else if (feat[11] >= RG_F1_MMD24_T1) v = max_i32(v, RG_F1_MMD24_S1);

  if (feat[12] >= RG_F1_HI60_T2) v = max_i32(v, RG_F1_HI60_S2);
  else if (feat[12] >= RG_F1_HI60_T1) v = max_i32(v, RG_F1_HI60_S1);

  if (feat[39] >= RG_F1_HID24_T2) v = max_i32(v, RG_F1_HID24_S2);
  else if (feat[39] >= RG_F1_HID24_T1) v = max_i32(v, RG_F1_HID24_S1);

  if (feat[18] >= RG_F1_TAIL_T) v = max_i32(v, RG_F1_TAIL_S);

  return v > RG_F1_CAP ? RG_F1_CAP : v;
}

static int32_t family2(const int32_t *feat) {
  int32_t v;

  if (feat[23] >= RG_F2_HIT_T2) v = RG_F2_HIT_S2;
  else if (feat[23] >= RG_F2_HIT_T1) v = RG_F2_HIT_S1;
  else v = 0;

  if (feat[24] >= RG_F2_DEL_T) v += RG_F2_DEL_S;
  return v > RG_F2_CAP ? RG_F2_CAP : v;
}

static int32_t family3(const int32_t *feat) {
  int note = feat[25] >= RG_F3_NOTE_T;
  int dirs = feat[26] >= RG_F3_DIRS_T;

  if (note != 0 && dirs != 0) return RG_F3_BOTH_S;
  if (note != 0) return RG_F3_NOTE_S;
  if (dirs != 0) return RG_F3_DIRS_S;
  return 0;
}

static int32_t family4(const int32_t *feat) {
  int32_t v = 0;

  /* 낯선 확장자가 생기기만 하는 것은 설치 프로그램과 브라우저, 백업도 한다. 헌 문서가 함께 바뀔 때만 센다. */
  if (feat[15] >= RG_F4_PRE) {
    if (feat[19] >= RG_F4_DBL_T2) v = RG_F4_DBL_S2;
    else if (feat[19] >= RG_F4_DBL_T1) v = RG_F4_DBL_S1;

    if (feat[20] >= RG_F4_NEW_T2) v = max_i32(v, RG_F4_NEW_S2);
    else if (feat[20] >= RG_F4_NEW_T1) v = max_i32(v, RG_F4_NEW_S1);
  }

  if (feat[21] >= RG_F4_REN_T) v = max_i32(v, RG_F4_REN_S);
  if (feat[22] >= RG_F4_CDP_T) v = max_i32(v, RG_F4_CDP_S);

  return v > RG_F4_CAP ? RG_F4_CAP : v;
}

static int32_t family5(const int32_t *feat) {
  return feat[27] >= RG_F5_INHIBIT_T ? RG_F5_INHIBIT_S : 0;
}

static int32_t family6(const int32_t *feat) {
  int32_t v = 0;

  if (feat[35] < RG_ACK_SUPPRESS_S) return 0;

  if (feat[1] >= RG_F6_MOD_T && feat[5] >= RG_F6_DIRS_T &&
      feat[16] >= RG_F6_PRE_PERM_T) {
    v = RG_F6_FAST_S;
  }
  if (feat[7] >= RG_F6_OVERFLOW_T && feat[15] >= RG_F6_PRE_T) {
    v = max_i32(v, RG_F6_SLOW_S);
  }
  return v;
}

/* strong = F1~F5 가운데 25점 이상인 가족 수(먼저 센다). 스크립트 10점은 주요 흔적이 있을 때만(5판) */
static int32_t family7(const int32_t *feat, int32_t strong) {
  int32_t v = 0;

  if ((feat[33] == 4 || feat[33] == 5 || feat[33] == 6) &&
      feat[32] < RG_F7_AGE_T && feat[31] >= RG_F7_WR_T) {
    v = RG_F7_SUSP_S;
  }
  if (feat[29] >= RG_F7_SCRIPT_T && feat[1] >= RG_F7_MOD_T && strong >= 1) {
    v = max_i32(v, RG_F7_SCRIPT_S);
  }
  return v;
}

static int32_t family8(const int32_t *feat) {
  return feat[30] >= RG_F8_LLM_T ? RG_F8_LLM_S : 0;
}

static int32_t family9(const int32_t *feat, int have_model, int32_t model_q16) {
  if (have_model == 0 || feat[35] < RG_ACK_SUPPRESS_S) return 0;
  if (model_q16 >= RG_F9_Q16_T3) return RG_F9_Q16_S3;
  if (model_q16 >= RG_F9_Q16_T2) return RG_F9_Q16_S2;
  if (model_q16 >= RG_F9_Q16_T1) return RG_F9_Q16_S1;
  return 0;
}

static void score_time(rg_score *s, uint32_t now_ms) {
  uint32_t d;

  if (s->started == 0u) {
    s->started = 1u;
    s->head_raw = now_ms;
    s->now = 0;
    return;
  }

  d = now_ms - s->head_raw;
  if (d < 0x80000000u) s->now += (int64_t)d; /* 뒤로 간 시각은 흐르지 않은 것으로 본다 */
  s->head_raw = now_ms;
}

void rg_score_init(rg_score *s) {
  memset(s, 0, sizeof(*s));
}

void rg_score_clear(rg_score *s) {
  rg_score_init(s);
}

void rg_score_step(rg_score *s, uint32_t now_ms, const int32_t feat[RG_NFEAT],
                   int have_model, int32_t model_q16, rg_verdict *out) {
  int32_t raw;
  int32_t level;
  int32_t i;
  int32_t strong5 = 0;

  score_time(s, now_ms);

  out->fam[0] = family1(feat);
  out->fam[1] = family2(feat);
  out->fam[2] = family3(feat);
  out->fam[3] = family4(feat);
  out->fam[4] = family5(feat);
  for (i = 0; i < 5; i++) {
    if (out->fam[i] >= RG_STRONG_MIN) strong5++;
  }
  out->fam[5] = family6(feat);
  out->fam[6] = family7(feat, strong5);
  out->fam[7] = family8(feat);
  out->fam[8] = family9(feat, have_model, model_q16);

  out->total = 0;
  out->strong = 0;
  for (i = 0; i < 9; i++) {
    if (i != 7) out->total += out->fam[i]; /* F8 은 꼬리표. 단계를 바꾸지 않는다 */
    if (i < 5 && out->fam[i] >= RG_STRONG_MIN) out->strong++;
  }

  if (out->total >= RG_LEVEL3_TOTAL && out->strong >= RG_LEVEL3_STRONG) {
    raw = 3;
  } else if (out->total >= RG_LEVEL2_TOTAL && out->strong >= RG_LEVEL2_STRONG) {
    raw = 2;
  } else if (out->total >= RG_LEVEL1_TOTAL || feat[38] >= 1) {
    raw = 1;
  } else {
    raw = 0;
  }

  s->last[raw] = s->now;
  s->have[raw] = 1u;
  if (raw == 3) s->latch3 = 1u;

  if (s->latch3 != 0u) {
    level = 3;
  } else {
    level = 0;
    for (i = 1; i <= 3; i++) {
      if (s->have[i] != 0u && s->now - s->last[i] <= (int64_t)RG_HOLD_MS) {
        level = i;
      }
    }
  }
  out->level = level;
}