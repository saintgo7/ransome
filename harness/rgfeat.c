#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "rg_event.h"
#include "rg_feat.h"

static const char *const feature_names[RG_NFEAT] = {
    "mod_doc_10", "mod_doc_60", "create_60", "delete_60", "rename_60",
    "dirs_60", "exts_60", "overflow_60", "mm_10", "mm_60", "mm_600",
    "mm_d24", "hient_low_60", "sampled_60", "mm_permille_60", "preexist_60",
    "preexist_permille_60", "ent_head_avg_60", "tail_bad_60", "dblext_60",
    "newext_top_60", "ren_doc2unk_60", "cdpair_60", "canary_hit_600",
    "canary_del_600", "note_max_60", "note_dirs_600", "inhibit_600",
    "proc_new_60", "script_host_60", "llm_ind_600", "susp_wr_kbps",
    "susp_age_s", "susp_loc", "mod_kb_60", "ack_age_s", "src_caps",
    "elevated", "tamper_600", "rsv"};

static void usage(void) {
  fprintf(stderr, "usage: rgfeat <file.rgl> [--every-ms 1000]\n");
}

static int parse_u32(const char *s, uint32_t *out) {
  char *end;
  unsigned long v = strtoul(s, &end, 10);
  if (end == s || *end != '\0' || v == 0ul || v > 0x7FFFFFFFul) return -1;
  *out = (uint32_t)v;
  return 0;
}

static void print_row(rg_feat *feat, uint32_t now) {
  int32_t fv[RG_NFEAT];
  int j;

  rg_feat_vector(feat, now, fv);
  printf("%" PRIu32, now);
  for (j = 0; j < RG_NFEAT; j++) printf(",%d", fv[j]);
  printf("\n");
}

int main(int argc, char **argv) {
  const char *path = NULL;
  uint32_t every = 1000u;
  rgl_in in;
  rg_feat feat;
  uint8_t rec[48];
  rg_event e;
  uint32_t step_t, last_t;
  int rc, i, j;

  for (i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--every-ms") == 0 && i + 1 < argc) {
      if (parse_u32(argv[++i], &every) != 0) {
        usage();
        return 2;
      }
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
  if (path == NULL) {
    usage();
    return 2;
  }
  if (rgl_open(&in, path) != 0) {
    fprintf(stderr, "rgfeat: %s\n", rgl_error());
    rgl_close(&in);
    return 2;
  }
  if (rgl_validate(&in) != 0) {
    fprintf(stderr, "rgfeat: %s\n", rgl_error());
    rgl_close(&in);
    return 2;
  }
  printf("t_ms");
  for (j = 0; j < RG_NFEAT; j++) printf(",%s", feature_names[j]);
  printf("\n");

  rg_feat_init(&feat);
  rg_feat_set_ctx(&feat, 0, 0, 0, 0, 0);
  rc = rgl_next(&in, rec);
  if (rc < 0) {
    fprintf(stderr, "rgfeat: %s\n", rgl_error());
    rgl_close(&in);
    return 2;
  }
  if (rc == 0) {
    rgl_close(&in);
    return 0;
  }
  rg_event_get(rec, &e);
  step_t = e.t_ms;
  last_t = e.t_ms;
  rg_feat_push(&feat, rec);

  while ((rc = rgl_next(&in, rec)) == 1) {
    rg_event_get(rec, &e);
    while ((int32_t)(step_t - e.t_ms) < 0) {
      print_row(&feat, step_t);
      step_t += every;
    }
    rg_feat_push(&feat, rec);
    last_t = e.t_ms;
  }
  if (rc < 0) {
    fprintf(stderr, "rgfeat: %s\n", rgl_error());
    rgl_close(&in);
    return 2;
  }
  while ((int32_t)(step_t - last_t) <= 0) {
    print_row(&feat, step_t);
    step_t += every;
  }
  rgl_close(&in);
  return 0;
}
