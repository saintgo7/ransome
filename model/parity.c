/* RGT1 을 C 로 평가한 값을 표준 출력에 한 줄씩 낸다. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "rg_tree.h"

#define MODEL_MAX (1024u * 1024u)
#define NFEAT 40

int main(int argc, char **argv) {
  FILE *fp;
  uint8_t *blob;
  long size;
  size_t got;
  int rc = 0;

  if (argc != 2) return 2;
  fp = fopen(argv[1], "rb");
  if (fp == NULL) return 2;
  if (fseek(fp, 0, SEEK_END) != 0) {
    fclose(fp);
    return 2;
  }
  size = ftell(fp);
  if (size <= 0 || (unsigned long)size > (unsigned long)MODEL_MAX) {
    fclose(fp);
    return 2;
  }
  if (fseek(fp, 0, SEEK_SET) != 0) {
    fclose(fp);
    return 2;
  }
  blob = (uint8_t *)malloc((size_t)size);
  if (blob == NULL) {
    fclose(fp);
    return 2;
  }
  got = fread(blob, 1, (size_t)size, fp);
  fclose(fp);
  if (got != (size_t)size) {
    free(blob);
    return 2;
  }
  if (rg_tree_check(blob, (size_t)size) != 0) {
    free(blob);
    return 2;
  }

  for (;;) {
    int32_t feat[NFEAT];
    int32_t out = 0;
    int j;
    for (j = 0; j < NFEAT; j++) {
      long long value;
      if (scanf("%lld", &value) != 1) {
        if (j == 0 && feof(stdin)) {
          free(blob);
          return rc;
        }
        free(blob);
        return 2;
      }
      feat[j] = (int32_t)value;
    }
    if (rg_tree_eval(blob, (size_t)size, feat, NFEAT, &out) != 0) {
      free(blob);
      return 2;
    }
    printf("%" PRId32 "\n", out);
  }
}
