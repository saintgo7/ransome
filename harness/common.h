#ifndef RG_HARNESS_COMMON_H
#define RG_HARNESS_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define RG_RGL_HEADER_SIZE 16u
#define RG_MODEL_MAX (1024u * 1024u)

typedef struct {
  FILE *fp;
  const char *path;
  uint64_t recno;
} rgl_in;

int rgl_open(rgl_in *r, const char *path);
int rgl_next(rgl_in *r, uint8_t rec[48]);
/* 처음부터 끝까지 검사한 뒤 다시 처음으로 되돌린다. 깨진 곳이 있으면 -1. */
int rgl_validate(rgl_in *r);
void rgl_close(rgl_in *r);
const char *rgl_error(void);

typedef struct {
  uint8_t *data;
  size_t len;
} rgt_model;

int model_load(rgt_model *m, const char *path);
void model_free(rgt_model *m);
int model_eval(const rgt_model *m, const int32_t feat[40], int32_t *out_q16);

/* 한 줄에서 "key": 값 하나를 찾는다. 없으면 0. */
int json_int_field(const char *line, const char *key, long long *out);
int json_str_field(const char *line, const char *key, char *out, size_t cap);

#endif
