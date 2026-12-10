#include "common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rg_event.h"
#include "rg_tree.h"

static char g_err[256];

static void set_err(const char *msg) {
  size_t i = 0;
  while (msg[i] != '\0' && i + 1u < sizeof(g_err)) {
    g_err[i] = msg[i];
    i++;
  }
  g_err[i] = '\0';
}

const char *rgl_error(void) { return g_err; }

int rgl_open(rgl_in *r, const char *path) {
  uint8_t h[RG_RGL_HEADER_SIZE];
  size_t n;
  unsigned int version, recsize, i;

  r->fp = NULL;
  r->path = path;
  r->recno = 0;
  g_err[0] = '\0';
  r->fp = fopen(path, "rb");
  if (r->fp == NULL) {
    set_err("cannot open record file");
    return -1;
  }
  n = fread(h, 1, sizeof(h), r->fp);
  if (n < sizeof(h)) {
    set_err("truncated header");
    goto fail;
  }
  if (memcmp(h, "RGL1", 4) != 0) {
    set_err("bad magic");
    goto fail;
  }
  version = (unsigned int)h[4] | ((unsigned int)h[5] << 8);
  recsize = (unsigned int)h[6] | ((unsigned int)h[7] << 8);
  if (version != 1u || recsize != 48u) {
    set_err("unsupported header");
    goto fail;
  }
  for (i = 8u; i < RG_RGL_HEADER_SIZE; i++) {
    if (h[i] != 0u) {
      set_err("bad header");
      goto fail;
    }
  }
  return 0;

fail:
  fclose(r->fp);
  r->fp = NULL;
  return -1;
}

int rgl_next(rgl_in *r, uint8_t rec[48]) {
  size_t n;
  int rc;

  n = fread(rec, 1, 48, r->fp);
  if (n == 0u) {
    if (ferror(r->fp)) {
      set_err("read error");
      return -1;
    }
    return 0;
  }
  if (n < 48u) {
    char buf[96];
    snprintf(buf, sizeof(buf), "record %llu: truncated", (unsigned long long)(r->recno + 1u));
    set_err(buf);
    return -1;
  }
  r->recno++;
  rc = rg_event_check(rec);
  if (rc != 0) {
    char buf[96];
    snprintf(buf, sizeof(buf), "record %llu: invalid event (%d)",
             (unsigned long long)r->recno, rc);
    set_err(buf);
    return -1;
  }
  return 1;
}

int rgl_validate(rgl_in *r) {
  uint8_t rec[48];
  int rc;

  while ((rc = rgl_next(r, rec)) == 1) {
  }
  if (rc < 0) return -1;
  if (fseek(r->fp, (long)RG_RGL_HEADER_SIZE, SEEK_SET) != 0) {
    set_err("cannot rewind record file");
    return -1;
  }
  r->recno = 0;
  return 0;
}

void rgl_close(rgl_in *r) {
  if (r->fp != NULL) {
    fclose(r->fp);
    r->fp = NULL;
  }
}

int model_load(rgt_model *m, const char *path) {
  FILE *fp;
  long sz;
  size_t n;
  int rc;
  unsigned int nfeat;

  m->data = NULL;
  m->len = 0;
  g_err[0] = '\0';
  fp = fopen(path, "rb");
  if (fp == NULL) {
    set_err("cannot open model");
    return -1;
  }
  if (fseek(fp, 0, SEEK_END) != 0) {
    fclose(fp);
    set_err("cannot read model");
    return -1;
  }
  sz = ftell(fp);
  if (sz <= 0 || (unsigned long)sz > (unsigned long)RG_MODEL_MAX) {
    fclose(fp);
    set_err("bad model size");
    return -1;
  }
  if (fseek(fp, 0, SEEK_SET) != 0) {
    fclose(fp);
    set_err("cannot read model");
    return -1;
  }
  m->data = (uint8_t *)malloc((size_t)sz);
  if (m->data == NULL) {
    fclose(fp);
    set_err("out of memory");
    return -1;
  }
  n = fread(m->data, 1, (size_t)sz, fp);
  fclose(fp);
  if (n != (size_t)sz) {
    set_err("truncated model");
    goto fail;
  }
  m->len = (size_t)sz;
  rc = rg_tree_check(m->data, m->len);
  if (rc != 0) {
    char buf[96];
    snprintf(buf, sizeof(buf), "invalid model (%d)", rc);
    set_err(buf);
    goto fail;
  }
  nfeat = (unsigned int)m->data[6] | ((unsigned int)m->data[7] << 8);
  if (nfeat != 40u) {
    set_err("model feature count is not 40");
    goto fail;
  }
  return 0;

fail:
  free(m->data);
  m->data = NULL;
  m->len = 0;
  return -1;
}

void model_free(rgt_model *m) {
  free(m->data);
  m->data = NULL;
  m->len = 0;
}

int model_eval(const rgt_model *m, const int32_t feat[40], int32_t *out_q16) {
  int rc = rg_tree_eval(m->data, m->len, feat, 40, out_q16);
  if (rc != 0) {
    char buf[96];
    snprintf(buf, sizeof(buf), "model evaluation failed (%d)", rc);
    set_err(buf);
    return -1;
  }
  return 0;
}

static const char *find_key(const char *line, const char *key) {
  size_t klen = strlen(key);
  const char *p = line;

  while ((p = strstr(p, key)) != NULL) {
    const char *q = p + klen;
    while (*q == ' ' || *q == '\t') q++;
    if (*q == ':') return q + 1;
    p += klen;
  }
  return NULL;
}

int json_int_field(const char *line, const char *key, long long *out) {
  const char *p = find_key(line, key);
  char *end;
  long long v;

  if (p == NULL) return 0;
  while (*p == ' ' || *p == '\t') p++;
  v = strtoll(p, &end, 10);
  if (end == p) return 0;
  *out = v;
  return 1;
}

int json_str_field(const char *line, const char *key, char *out, size_t cap) {
  const char *p = find_key(line, key);
  size_t i = 0;

  if (p == NULL || cap == 0u) return 0;
  while (*p == ' ' || *p == '\t') p++;
  if (*p != '"') return 0;
  p++;
  while (*p != '\0' && *p != '"') {
    if (*p == '\\' && p[1] != '\0') p++;
    if (i + 1u < cap) out[i++] = *p;
    p++;
  }
  out[i] = '\0';
  return 1;
}
