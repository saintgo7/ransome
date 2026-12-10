#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "rg_event.h"
#include "rg_feat.h"
#include "rg_score.h"

#define EVAL_MS 250u
#define TAIL_MS 5000u

typedef struct {
  rg_feat feat;
  rg_score score;
  const rgt_model *model;
  uint32_t first_t;
  int prev_level;
  int max_level;
  int have_first2;
  uint32_t first2;
} replay_ctx;

static void usage(void) {
  fprintf(stderr,
          "usage: rgreplay <file.rgl> [--model model.rgt] "
          "[--truth truth.jsonl --epoch-wall <unix ms>]\n");
}

static int parse_ll(const char *s, long long *out) {
  char *end;
  long long v = strtoll(s, &end, 10);
  if (end == s || *end != '\0') return -1;
  *out = v;
  return 0;
}

static void eval_at(replay_ctx *c, uint32_t now) {
  int32_t fv[RG_NFEAT];
  int32_t q16 = 0;
  rg_verdict v;
  int j;

  rg_feat_vector(&c->feat, now, fv);
  if (c->model != NULL && model_eval(c->model, fv, &q16) != 0) {
    fprintf(stderr, "rgreplay: %s\n", rgl_error());
    exit(2);
  }
  rg_score_step(&c->score, now, fv, c->model != NULL, q16, &v);
  if (v.level > c->max_level) c->max_level = v.level;
  if (!c->have_first2 && v.level >= 2) {
    c->have_first2 = 1;
    c->first2 = now - c->first_t;
  }
  if (v.level != c->prev_level) {
    printf("LEVEL %d t=%" PRIu32 " total=%d strong=%d fam=", v.level,
           now - c->first_t, v.total, v.strong);
    for (j = 0; j < 9; j++) printf("%s%d", j == 0 ? "" : ",", v.fam[j]);
    printf("\n");
    c->prev_level = v.level;
  }
}

static int count_truth(const char *path, long long epoch_wall, int have_first2,
                       uint32_t first2, long long *before2, long long *total) {
  FILE *fp = fopen(path, "r");
  char *line = NULL;
  size_t cap = 0;
  long long threshold = have_first2 ? epoch_wall + (long long)first2 : 0;

  *before2 = 0;
  *total = 0;
  if (fp == NULL) return -1;
  while (getline(&line, &cap, fp) >= 0) {
    char op[32];
    long long wall;
    if (!json_str_field(line, "\"op\"", op, sizeof(op))) continue;
    if (strcmp(op, "destroy") != 0) continue;
    if (!json_int_field(line, "\"wall\"", &wall)) continue;
    (*total)++;
    if (!have_first2 || wall < threshold) (*before2)++;
  }
  free(line);
  fclose(fp);
  return 0;
}

int main(int argc, char **argv) {
  const char *path = NULL;
  const char *model_path = NULL;
  const char *truth_path = NULL;
  long long epoch_wall = 0;
  int have_epoch = 0;
  rgt_model model;
  rgl_in in;
  replay_ctx ctx;
  uint8_t rec[48];
  rg_event e;
  uint32_t eval_t, last_t, target;
  uint64_t records = 0;
  int rc, i;

  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
      model_path = argv[++i];
    } else if (strcmp(argv[i], "--truth") == 0 && i + 1 < argc) {
      truth_path = argv[++i];
    } else if (strcmp(argv[i], "--epoch-wall") == 0 && i + 1 < argc) {
      if (parse_ll(argv[++i], &epoch_wall) != 0) {
        usage();
        return 2;
      }
      have_epoch = 1;
    } else if (argv[i][0] == '-' && argv[i][1] == '-') {
      usage();
      return 2;
    } else if (path == NULL) {
      path = argv[i];
    } else {
      usage();
      return 2;
    }
  }
  if (path == NULL || (truth_path != NULL) != have_epoch) {
    usage();
    return 2;
  }
  memset(&model, 0, sizeof(model));
  if (model_path != NULL && model_load(&model, model_path) != 0) {
    fprintf(stderr, "rgreplay: %s\n", rgl_error());
    model_free(&model);
    return 2;
  }
  if (rgl_open(&in, path) != 0) {
    fprintf(stderr, "rgreplay: %s\n", rgl_error());
    rgl_close(&in);
    model_free(&model);
    return 2;
  }
  if (rgl_validate(&in) != 0) {
    fprintf(stderr, "rgreplay: %s\n", rgl_error());
    rgl_close(&in);
    model_free(&model);
    return 2;
  }
  memset(&ctx, 0, sizeof(ctx));
  ctx.model = model_path != NULL ? &model : NULL;
  rg_feat_init(&ctx.feat);
  rg_score_init(&ctx.score);
  rg_feat_set_ctx(&ctx.feat, 0, 0, 0, 0, 0);

  rc = rgl_next(&in, rec);
  if (rc < 0) {
    fprintf(stderr, "rgreplay: %s\n", rgl_error());
    rgl_close(&in);
    model_free(&model);
    return 2;
  }
  if (rc == 0) {
    if (truth_path != NULL) {
      long long before2, total;
      if (count_truth(truth_path, epoch_wall, 0, 0, &before2, &total) != 0) {
        fprintf(stderr, "rgreplay: cannot open truth file\n");
        rgl_close(&in);
        model_free(&model);
        return 2;
      }
      printf("LOSS before2=%lld total=%lld\n", before2, total);
    }
    printf("END records=0 max_level=0 first2=-1\n");
    rgl_close(&in);
    model_free(&model);
    return 0;
  }

  rg_event_get(rec, &e);
  ctx.first_t = e.t_ms;
  last_t = e.t_ms;
  eval_t = e.t_ms;
  rg_feat_push(&ctx.feat, rec);
  records = 1;

  while ((rc = rgl_next(&in, rec)) == 1) {
    rg_event_get(rec, &e);
    while ((int32_t)(eval_t - e.t_ms) < 0) {
      eval_at(&ctx, eval_t);
      eval_t += EVAL_MS;
    }
    rg_feat_push(&ctx.feat, rec);
    records++;
    last_t = e.t_ms;
  }
  if (rc < 0) {
    fprintf(stderr, "rgreplay: %s\n", rgl_error());
    rgl_close(&in);
    model_free(&model);
    return 2;
  }
  target = last_t + TAIL_MS;
  while ((int32_t)(eval_t - target) <= 0) {
    eval_at(&ctx, eval_t);
    eval_t += EVAL_MS;
  }

  if (truth_path != NULL) {
    long long before2, total;
    if (count_truth(truth_path, epoch_wall, ctx.have_first2, ctx.first2,
                    &before2, &total) != 0) {
      fprintf(stderr, "rgreplay: cannot open truth file\n");
      rgl_close(&in);
      model_free(&model);
      return 2;
    }
    printf("LOSS before2=%lld total=%lld\n", before2, total);
  }
  if (ctx.have_first2) {
    printf("END records=%llu max_level=%d first2=%" PRIu32 "\n",
           (unsigned long long)records, ctx.max_level, ctx.first2);
  } else {
    printf("END records=%llu max_level=%d first2=-1\n",
           (unsigned long long)records, ctx.max_level);
  }
  rgl_close(&in);
  model_free(&model);
  return 0;
}
