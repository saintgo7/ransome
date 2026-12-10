#include "rg_msg.h"
#include "rg_sha256.h"

static uint16_t rd16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void wr32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* 온전한 UTF-8 로 끝나는 가장 긴 앞부분. 잘린 글자와 잘못된 글자는 버린다. */
static size_t utf8_prefix(const uint8_t *s, size_t n) {
  size_t i = 0;
  while (i < n) {
    uint8_t c = s[i];
    size_t need, k;
    if (c < 0x80u) { i++; continue; }
    if (c >= 0xc2u && c <= 0xdfu) need = 1;
    else if (c >= 0xe0u && c <= 0xefu) need = 2;
    else if (c >= 0xf0u && c <= 0xf4u) need = 3;
    else break;
    if (need >= n - i) break;
    for (k = 1; k <= need; k++) if ((s[i + k] & 0xc0u) != 0x80u) break;
    if (k <= need) break;
    if (c == 0xe0u && s[i + 1] < 0xa0u) break;
    if (c == 0xedu && s[i + 1] >= 0xa0u) break;
    if (c == 0xf0u && s[i + 1] < 0x90u) break;
    if (c == 0xf4u && s[i + 1] >= 0x90u) break;
    i += need + 1u;
  }
  return i;
}

static size_t field_len(const char *s, size_t cap) {
  size_t n = 0;
  while (n < cap && s[n] != '\0') n++;
  return n;
}

static void put_text(uint8_t *dst, size_t cap, const char *src) {
  size_t n = utf8_prefix((const uint8_t *)src, field_len(src, cap));
  size_t i;
  for (i = 0; i < n; i++) dst[i] = (uint8_t)src[i];
  for (; i < cap; i++) dst[i] = 0;
}

static void get_text(char *dst, size_t cap, const uint8_t *src) {
  size_t n = 0, i;
  while (n < cap && src[n] != 0) n++;
  n = utf8_prefix(src, n);
  for (i = 0; i < n; i++) dst[i] = (char)src[i];
  dst[n] = '\0';
}

void rg_msg_put(uint8_t out[128], const rg_msg *m, const uint8_t key[32]) {
  uint8_t mac[32];
  int i;
  for (i = 0; i < 128; i++) out[i] = 0;
  out[0] = (uint8_t)'R'; out[1] = (uint8_t)'G'; out[2] = (uint8_t)'M'; out[3] = (uint8_t)'1';
  out[4] = 1;
  out[5] = m->type;
  out[6] = m->level;
  out[7] = m->flags;
  wr32(out + 8, m->site_id);
  for (i = 0; i < 8; i++) out[12 + i] = m->agent_id[i];
  wr32(out + 20, m->boot_id);
  wr32(out + 24, m->seq);
  wr32(out + 28, m->unix_time);
  wr16(out + 32, m->fam_mask);
  wr16(out + 34, m->total);
  wr16(out + 36, m->mm_60);
  wr16(out + 38, m->files_est);
  out[40] = m->os_code;
  out[41] = m->src_caps;
  wr16(out + 42, m->agent_ver);
  put_text(out + 44, 32, m->host);
  put_text(out + 76, 36, m->note);
  rg_hmac_sha256(key, 32, out, 112, mac);
  for (i = 0; i < 16; i++) out[112 + i] = mac[i];
}

int rg_msg_get(const uint8_t *in, size_t n, const uint8_t key[32], rg_msg *m) {
  uint8_t mac[32];
  uint32_t diff = 0;
  rg_msg t;
  int i;
  if (n != 128u) return -1;
  if (in[0] != (uint8_t)'R' || in[1] != (uint8_t)'G' || in[2] != (uint8_t)'M' || in[3] != (uint8_t)'1' || in[4] != 1u) return -2;
  rg_hmac_sha256(key, 32, in, 112, mac);
  for (i = 0; i < 16; i++) diff |= (uint32_t)(mac[i] ^ in[112 + i]);
  if (diff != 0) return -3;
  if (in[5] < 1u || in[5] > 5u) return -4;
  if (in[6] > 3u) return -4;
  if ((in[7] & 0xfcu) != 0) return -4;
  if ((rd16(in + 32) & 0xfe00u) != 0) return -4;
  if (in[40] != 0u && in[40] != 51u && in[40] != 61u && in[40] != 62u && in[40] != 63u && in[40] != 100u) return -4;
  for (i = 0; i < (int)sizeof t; i++) ((uint8_t *)&t)[i] = 0;
  t.type = in[5];
  t.level = in[6];
  t.flags = in[7];
  t.site_id = rd32(in + 8);
  for (i = 0; i < 8; i++) t.agent_id[i] = in[12 + i];
  t.boot_id = rd32(in + 20);
  t.seq = rd32(in + 24);
  t.unix_time = rd32(in + 28);
  t.fam_mask = rd16(in + 32);
  t.total = rd16(in + 34);
  t.mm_60 = rd16(in + 36);
  t.files_est = rd16(in + 38);
  t.os_code = in[40];
  t.src_caps = in[41];
  t.agent_ver = rd16(in + 42);
  get_text(t.host, 32, in + 44);
  get_text(t.note, 36, in + 76);
  *m = t;
  return 0;
}

int rg_peers_accept(rg_peers *t, const rg_msg *m, uint32_t now_ms) {
  int i, slot = -1, victim = -1;
  uint32_t best_age = 0;
  rg_peer *p = NULL;
  for (i = 0; i < 256; i++) {
    uint32_t age;
    if (!t->p[i].used) { if (slot < 0) slot = i; continue; }
    if (t->p[i].agent_id[0] == m->agent_id[0] && t->p[i].agent_id[1] == m->agent_id[1] &&
        t->p[i].agent_id[2] == m->agent_id[2] && t->p[i].agent_id[3] == m->agent_id[3] &&
        t->p[i].agent_id[4] == m->agent_id[4] && t->p[i].agent_id[5] == m->agent_id[5] &&
        t->p[i].agent_id[6] == m->agent_id[6] && t->p[i].agent_id[7] == m->agent_id[7]) { p = &t->p[i]; break; }
    age = now_ms - t->p[i].t_ms;
    if (victim < 0 || age > best_age) { victim = i; best_age = age; }
  }
  if (p != NULL) {
    if (m->boot_id == p->boot_id) {
      if (m->seq <= p->seq) return 0;
    } else {
      if (m->boot_id == p->old_boot) return 0;
    }
    if ((uint32_t)(now_ms - p->t_ms) >= 1000u) { p->burst = 0; p->t_ms = now_ms; }
    if (p->burst >= 20u) return 0;
    if (m->boot_id != p->boot_id) {
      p->old_boot = p->boot_id;
      p->boot_id = m->boot_id;
    }
    p->seq = m->seq;
    p->burst++;
    return 1;
  }
  if (slot < 0) slot = victim;
  p = &t->p[slot];
  for (i = 0; i < 8; i++) p->agent_id[i] = m->agent_id[i];
  p->boot_id = m->boot_id;
  p->old_boot = m->boot_id;
  p->seq = m->seq;
  p->t_ms = now_ms;
  p->burst = 1;
  p->used = 1;
  return 1;
}