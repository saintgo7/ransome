/* 시험 실행을 진짜 탐지기로 250ms 마다 재생한다. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rg_event.h"
#include "rg_feat.h"
#include "rg_score.h"
#include "rg_tree.h"

#define EVAL_MS 250u
#define TAIL_MS 5000u
#define MODEL_MAX (1024u * 1024u)
#define RGL_HEADER_SIZE 16u

typedef struct {
  uint8_t *data;
  size_t len;
} model_blob;

typedef struct {
  rg_feat feat;
  rg_score score;
  const model_blob *model;
  uint32_t first_t;
  int have_first2;
  uint32_t first2;
  int max_level;
  uint64_t records;
} replay_ctx;

static int parse_u32(const char *s, uint32_t *out) {
  char *end;
  unsigned long v = strtoul(s, &end, 10);
  if (end == s || *end != '\0' || v == 0ul || v > 0x7FFFFFFFul) return -1;
  *out = (uint32_t)v;
  return 0;
}

static int load_model(const char *path, model_blob *m) {
  FILE *fp = fopen(path, "rb");
  long size;
  size_t got;
  unsigned int nfeat;
  int rc;

  m->data = NULL;
  m->len = 0;
  if (fp == NULL) return -1;
  if (fseek(fp, 0, SEEK_END) != 0) {
    fclose(fp);
    return -1;
  }
  size = ftell(fp);
  if (size <= 0 || (unsigned long)size > (unsigned long)MODEL_MAX) {
    fclose(fp);
    return -1;
  }
  if (fseek(fp, 0, SEEK_SET) != 0) {
    fclose(fp);
    return -1;
  }
  m->data = (uint8_t *)malloc((size_t)size);
  if (m->data == NULL) {
    fclose(fp);
    return -1;
  }
  got = fread(m->data, 1, (size_t)size, fp);
  fclose(fp);
  if (got != (size_t)size) return -1;
  m->len = (size_t)size;
  rc = rg_tree_check(m->data, m->len);
  if (rc != 0) {
    fprintf(stderr, "replay: 잘못된 모델 (%d)\n", rc);
    return -1;
  }
  nfeat = (unsigned int)m->data[6] | ((unsigned int)m->data[7] << 8);
  if (nfeat != RG_NFEAT) {
    fprintf(stderr, "replay: 모델 특징 수가 %d 가 아닙니다\n", RG_NFEAT);
    return -1;
  }
  return 0;
}

static int open_rgl(const char *path, FILE **out) {
  uint8_t header[RGL_HEADER_SIZE];
  unsigned int version, recsize, i;
  FILE *fp = fopen(path, "rb");

  if (fp == NULL) return -1;
  if (fread(header, 1, sizeof(header), fp) != sizeof(header)) {
    fclose(fp);
    return -1;
  }
  version = (unsigned int)header[4] | ((unsigned int)header[5] << 8);
  recsize = (unsigned int)header[6] | ((unsigned int)header[7] << 8);
  if (memcmp(header, "RGL1", 4) != 0 || version != 1u || recsize != 48u) {
    fclose(fp);
    return -1;
  }
  for (i = 8u; i < RGL_HEADER_SIZE; i++) {
    if (header[i] != 0u) {
      fclose(fp);
      return -1;
    }
  }
  *out = fp;
  return 0;
}

static int next_record(FILE *fp, uint8_t rec[48]) {
  size_t got = fread(rec, 1, 48, fp);
  if (got == 0u) return ferror(fp) ? -1 : 0;
  if (got < 48u) return -1;
  return rg_event_check(rec) == 0 ? 1 : -1;
}

static void eval_at(replay_ctx *ctx, uint32_t now) {
  int32_t fv[RG_NFEAT];
  int32_t q16 = 0;
  rg_verdict verdict;

  rg_feat_vector(&ctx->feat, now, fv);
  if (ctx->model != NULL) {
    int rc = rg_tree_eval(ctx->model->data, ctx->model->len, fv, RG_NFEAT, &q16);
    if (rc != 0) {
      fprintf(stderr, "replay: 모델 평가 실패 (%d)\n", rc);
      exit(2);
    }
  }
  rg_score_step(&ctx->score, now, fv, ctx->model != NULL, q16, &verdict);
  if (verdict.level > ctx->max_level) ctx->max_level = verdict.level;
  if (!ctx->have_first2 && verdict.level >= 2) {
    ctx->have_first2 = 1;
    ctx->first2 = now - ctx->first_t;
  }
}

int main(int argc, char **argv) {
  const char *path = NULL;
  const char *model_path = NULL;
  uint32_t every = EVAL_MS;
  model_blob model;
  FILE *fp = NULL;
  replay_ctx ctx;
  uint8_t rec[48];
  rg_event event;
  uint32_t eval_t, last_t, target;
  int rc, i;

  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
      model_path = argv[++i];
    } else if (strcmp(argv[i], "--every-ms") == 0 && i + 1 < argc) {
      if (parse_u32(argv[++i], &every) != 0) return 2;
    } else if (argv[i][0] == '-' && argv[i][1] == '-') {
      return 2;
    } else if (path == NULL) {
      path = argv[i];
    } else {
      return 2;
    }
  }
  if (path == NULL) return 2;

  memset(&model, 0, sizeof(model));
  if (model_path != NULL && load_model(model_path, &model) != 0) {
    free(model.data);
    return 2;
  }
  if (open_rgl(path, &fp) != 0) {
    fprintf(stderr, "replay: 기록을 열 수 없습니다: %s\n", path);
    free(model.data);
    return 2;
  }

  memset(&ctx, 0, sizeof(ctx));
  ctx.model = model_path != NULL ? &model : NULL;
  rg_feat_init(&ctx.feat);
  rg_score_init(&ctx.score);
  rg_feat_set_ctx(&ctx.feat, 0, 0, 0, 0, 0);

  rc = next_record(fp, rec);
  if (rc < 0) {
    fprintf(stderr, "replay: 기록이 깨졌습니다\n");
    fclose(fp);
    free(model.data);
    return 2;
  }
  if (rc == 0) {
    printf("END first2=-1 max_level=0 records=0\n");
    fclose(fp);
    free(model.data);
    return 0;
  }

  rg_event_get(rec, &event);
  ctx.first_t = event.t_ms;
  last_t = event.t_ms;
  eval_t = event.t_ms;
  rg_feat_push(&ctx.feat, rec);
  ctx.records = 1;

  while ((rc = next_record(fp, rec)) == 1) {
    rg_event_get(rec, &event);
    while ((int32_t)(eval_t - event.t_ms) < 0) {
      eval_at(&ctx, eval_t);
      eval_t += every;
    }
    rg_feat_push(&ctx.feat, rec);
    ctx.records++;
    last_t = event.t_ms;
  }
  if (rc < 0) {
    fprintf(stderr, "replay: 기록이 깨졌습니다\n");
    fclose(fp);
    free(model.data);
    return 2;
  }
  target = last_t + TAIL_MS;
  while ((int32_t)(eval_t - target) <= 0) {
    eval_at(&ctx, eval_t);
    eval_t += every;
  }

  if (ctx.have_first2) {
    printf("END first2=%" PRIu32 " max_level=%d records=%" PRIu64 "\n",
           ctx.first2, ctx.max_level, ctx.records);
  } else {
    printf("END first2=-1 max_level=%d records=%" PRIu64 "\n",
           ctx.max_level, ctx.records);
  }
  fclose(fp);
  free(model.data);
  return 0;
}
