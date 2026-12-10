#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "rg_msg.h"
#include "rg_sha256.h"

static int fails;

#define CHECK(c, msg) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, (msg)); fails++; } } while (0)

static int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int unhex(const char *s, uint8_t *out, size_t n) {
  size_t i;
  for (i = 0; i < n; i++) {
    int a = hexval(s[2 * i]), b = hexval(s[2 * i + 1]);
    if (a < 0 || b < 0) return 0;
    out[i] = (uint8_t)((unsigned)a * 16u + (unsigned)b);
  }
  return 1;
}

static void sha_case(const uint8_t *p, size_t n, const char *expect, int split) {
  static const char *hx = "0123456789abcdef";
  uint8_t out[32], want[32];
  char got[65];
  rg_sha256 s;
  size_t i;
  if (!unhex(expect, want, 32)) { CHECK(0, "bad sha vector"); return; }
  rg_sha256_init(&s);
  if (split) {
    size_t off = 0;
    uint32_t step = 1;
    while (off < n) {
      size_t take = step;
      if (take > n - off) take = n - off;
      rg_sha256_update(&s, p + off, take);
      off += take;
      step = step * 3u + 1u;
      if (step > 97u) step = 1;
    }
  } else {
    rg_sha256_update(&s, p, n);
  }
  rg_sha256_final(&s, out);
  for (i = 0; i < 32; i++) {
    got[2 * i] = hx[out[i] >> 4];
    got[2 * i + 1] = hx[out[i] & 15u];
  }
  got[64] = '\0';
  CHECK(!strcmp(got, expect), "sha256 mismatch");
}

static void hmac_case(const uint8_t *key, size_t klen, const uint8_t *data, size_t n, const char *expect) {
  uint8_t out[32], want[32];
  if (!unhex(expect, want, 32)) { CHECK(0, "bad hmac vector"); return; }
  rg_hmac_sha256(key, klen, data, n, out);
  CHECK(!memcmp(out, want, 32), "hmac mismatch");
}

typedef struct {
  const char *packet;
  int type, level, flags;
  uint32_t site_id, boot_id, seq, unix_time;
  const char *agent_id;
  int fam_mask, total, mm_60, files_est, os_code, src_caps, agent_ver;
  const char *host, *note;
} vec_t;

static const vec_t vecs[] = {
  {
    "52474d31010203018988caf00102030405060708d4c3b2a10700000080eb196b0b0082000c00250033210100ed9a8ceab3842d504333000000000000000000000000000000000000000000006261636b75705f746f6f6c2e65786500000000000000000000000000000000000000000088f8377c64f77419ea532a198356b5ae",
    2, 3, 1, 0xf0ca8889u, 2712847316u, 7u, 1796860800u, "0102030405060708",
    11, 130, 12, 37, 51, 33, 1, "회계-PC3", "backup_tool.exe"
  },
  {
    "52474d31010100008988caf00102030405060708d4c3b2a10100000080eb196b000000000000000033210100ed9a8ceab3842d504333000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007a6973065c9ba360eb91c6e868fadb6c",
    1, 0, 0, 0xf0ca8889u, 2712847316u, 1u, 1796860800u, "0102030405060708",
    0, 0, 0, 0, 51, 33, 1, "회계-PC3", ""
  },
  {
    "52474d31010403018988caf00102030405060708d4c3b2a1ffffffff80eb196b0b0082000c0025003321010041414141414141414141414141414141414141414141414141414141414141414e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e7d9d67971ef4cb51f87fac084d97f894",
    4, 3, 1, 0xf0ca8889u, 2712847316u, 4294967295u, 1796860800u, "0102030405060708",
    11, 130, 12, 37, 51, 33, 1,
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "NNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN"
  },
  {
    "52474d31010303018988caf00102030405060708d4c3b2a10700000080eb196b0b00ffff0c00ffff33210100ed9a8ceab3842d504333000000000000000000000000000000000000000000006261636b75705f746f6f6c2e6578650000000000000000000000000000000000000000002369acc6ce29550b1d0d163283d22829",
    3, 3, 1, 0xf0ca8889u, 2712847316u, 7u, 1796860800u, "0102030405060708",
    11, 65535, 12, 65535, 51, 33, 1, "회계-PC3", "backup_tool.exe"
  }
};

static void test_vectors(const uint8_t key[32]) {
  size_t v;
  for (v = 0; v < sizeof vecs / sizeof vecs[0]; v++) {
    const vec_t *e = &vecs[v];
    uint8_t in[128], out[128], aid[8];
    rg_msg m;
    CHECK(unhex(e->packet, in, 128), "packet hex");
    CHECK(unhex(e->agent_id, aid, 8), "agent id hex");
    CHECK(rg_msg_get(in, 128, key, &m) == 0, "vector get");
    CHECK(m.type == e->type && m.level == e->level && m.flags == e->flags, "vector head");
    CHECK(m.site_id == e->site_id && m.boot_id == e->boot_id && m.seq == e->seq && m.unix_time == e->unix_time,
          "vector numbers");
    CHECK(!memcmp(m.agent_id, aid, 8), "vector agent id");
    CHECK(m.fam_mask == e->fam_mask && m.total == e->total && m.mm_60 == e->mm_60 && m.files_est == e->files_est,
          "vector scores");
    CHECK(m.os_code == e->os_code && m.src_caps == e->src_caps && m.agent_ver == e->agent_ver, "vector tail");
    CHECK(!strcmp(m.host, e->host), "vector host");
    CHECK(!strcmp(m.note, e->note), "vector note");
    rg_msg_put(out, &m, key);
    CHECK(!memcmp(in, out, 128), "vector round trip");
  }
}

static void test_lengths(const uint8_t key[32]) {
  uint8_t in[128], buf[200];
  rg_msg m;
  size_t n;
  CHECK(unhex(vecs[0].packet, in, 128), "length packet");
  memcpy(buf, in, 128);
  memset(buf + 128, 0, sizeof buf - 128);
  for (n = 0; n <= 200; n++) {
    int r = rg_msg_get(buf, n, key, &m);
    if (n == 128) CHECK(r == 0, "length 128 accepted");
    else CHECK(r == -1, "wrong length rejected");
  }
}

static void test_truncation(const uint8_t key[32]) {
  rg_msg m, g;
  uint8_t pkt[128], mac[32];
  memset(&m, 0, sizeof m);
  m.type = 1;
  m.os_code = 51;
  m.agent_ver = 1;
  memset(m.host, 'A', 30);
  m.host[30] = (char)0xedu;
  m.host[31] = (char)0x95u;             /* "한" 의 앞 두 바이트 */
  m.host[32] = '\0';
  memset(m.note, 'B', 34);
  m.note[34] = (char)0xf0u;
  m.note[35] = (char)0x9fu;             /* "🙂" 의 앞 두 바이트 */
  m.note[36] = '\0';
  rg_msg_put(pkt, &m, key);
  CHECK(rg_msg_get(pkt, 128, key, &g) == 0, "truncated packet accepted");
  CHECK(strlen(g.host) == 30, "host cut at character boundary");
  CHECK(strlen(g.note) == 34, "note cut at character boundary");
  CHECK(pkt[44 + 30] == 0 && pkt[44 + 31] == 0, "host padding");
  CHECK(pkt[76 + 34] == 0 && pkt[76 + 35] == 0, "note padding");

  memset(&m, 0, sizeof m);
  m.type = 1;
  m.os_code = 51;
  m.agent_ver = 1;
  memset(m.host, 'A', 29);
  memcpy(m.host + 29, "한", 3);
  m.host[32] = '\0';
  memset(m.note, 'B', 32);
  memcpy(m.note + 32, "🙂", 4);
  m.note[36] = '\0';
  rg_msg_put(pkt, &m, key);
  CHECK(rg_msg_get(pkt, 128, key, &g) == 0, "whole character packet");
  CHECK(!strcmp(g.host, m.host) && strlen(g.host) == 32, "whole Korean kept");
  CHECK(!strcmp(g.note, m.note) && strlen(g.note) == 36, "whole emoji kept");

  /* 받는 쪽도 글자 중간에서 끊긴 칸을 다듬는다. MAC 은 다시 맞춘다. */
  memset(&m, 0, sizeof m);
  m.type = 1;
  m.os_code = 51;
  m.agent_ver = 1;
  memset(m.host, 'A', 30);
  m.host[30] = '\0';
  rg_msg_put(pkt, &m, key);
  pkt[44 + 30] = 0xedu;
  pkt[44 + 31] = 0x95u;
  rg_hmac_sha256(key, 32, pkt, 112, mac);
  memcpy(pkt + 112, mac, 16);
  CHECK(rg_msg_get(pkt, 128, key, &g) == 0, "bad utf8 tail accepted");
  CHECK(strlen(g.host) == 30, "receive trims partial character");
}

static void peer_msg(rg_msg *m, unsigned id, uint32_t boot, uint32_t seq) {
  memset(m, 0, sizeof *m);
  m->agent_id[0] = (uint8_t)id;
  m->agent_id[1] = (uint8_t)(id >> 8);
  m->boot_id = boot;
  m->seq = seq;
}

static void test_peers(void) {
  rg_peers t;
  rg_msg m;
  int i;
  memset(&t, 0, sizeof t);
  peer_msg(&m, 1, 100, 1);
  CHECK(rg_peers_accept(&t, &m, 0) == 1, "first peer");
  CHECK(rg_peers_accept(&t, &m, 10) == 0, "replay");
  m.seq = 2;
  CHECK(rg_peers_accept(&t, &m, 20) == 1, "growing seq");
  m.seq = 1;
  CHECK(rg_peers_accept(&t, &m, 30) == 0, "smaller seq");
  m.seq = 0xfffffffeu;
  CHECK(rg_peers_accept(&t, &m, 40) == 1, "large seq");
  m.seq = 0xffffffffu;
  CHECK(rg_peers_accept(&t, &m, 50) == 1, "largest seq");
  m.seq = 0;
  CHECK(rg_peers_accept(&t, &m, 60) == 0, "wrap not accepted");
  m.seq = 1;
  CHECK(rg_peers_accept(&t, &m, 70) == 0, "wrap restart not accepted");
  m.boot_id = 200;
  m.seq = 1;
  CHECK(rg_peers_accept(&t, &m, 80) == 1, "new boot");
  m.boot_id = 100;
  m.seq = 99;
  CHECK(rg_peers_accept(&t, &m, 90) == 0, "old boot rejected");

  memset(&t, 0, sizeof t);
  peer_msg(&m, 2, 1, 0);
  for (i = 1; i <= 25; i++) {
    int r;
    m.seq = (uint32_t)i;
    r = rg_peers_accept(&t, &m, 5000);
    CHECK(r == (i <= 20 ? 1 : 0), "20 per second");
  }
  m.seq = 26;
  CHECK(rg_peers_accept(&t, &m, 5999) == 0, "rate window still closed");
  CHECK(rg_peers_accept(&t, &m, 6000) == 1, "rate window reopened");

  memset(&t, 0, sizeof t);
  peer_msg(&m, 3, 1, 0);
  for (i = 1; i <= 20; i++) {
    m.seq = (uint32_t)i;
    CHECK(rg_peers_accept(&t, &m, (uint32_t)i) == 1, "spaced rate burst");
  }
  m.seq = 21;
  CHECK(rg_peers_accept(&t, &m, 100) == 0, "spaced rate still closed");
  CHECK(rg_peers_accept(&t, &m, 1001) == 1, "next fixed window");

  memset(&t, 0, sizeof t);
  for (i = 0; i < 256; i++) {
    peer_msg(&m, (unsigned)i, 1, 1);
    CHECK(rg_peers_accept(&t, &m, (uint32_t)i) == 1, "fill peers");
  }
  peer_msg(&m, 0xabcd, 1, 1);
  CHECK(rg_peers_accept(&t, &m, 1000) == 1, "new peer when full");
  CHECK(t.p[0].used == 1 && t.p[0].agent_id[0] == 0xcd && t.p[0].agent_id[1] == 0xab,
        "oldest peer evicted");
  CHECK(t.p[1].agent_id[0] == 1 && t.p[1].agent_id[1] == 0, "newer peer kept");
}

int main(void) {
  static uint8_t big[1000000];
  uint8_t key[32];
  static const uint8_t k1[20] = {0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
                                 0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b};
  static const uint8_t k3[20] = {0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,
                                 0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa};
  static const uint8_t k4[25] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25};
  static const uint8_t k6[131] = {
    0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,
    0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,
    0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,
    0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,
    0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,
    0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,
    0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,
    0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,
    0xaa,0xaa,0xaa
  };
  uint8_t d3[50], d4[50];
  memset(d3, 0xdd, sizeof d3);
  memset(d4, 0xcd, sizeof d4);
  memset(big, 'a', sizeof big);
  CHECK(unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key, 32), "site key");

  sha_case((const uint8_t *)"", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 0);
  sha_case((const uint8_t *)"abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 1);
  sha_case((const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
           "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", 1);
  sha_case((const uint8_t *)"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
           112, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1", 0);
  sha_case(big, sizeof big, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", 1);

  hmac_case(k1, sizeof k1, (const uint8_t *)"Hi There", 8,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
  hmac_case((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  hmac_case(k3, sizeof k3, d3, sizeof d3,
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
  hmac_case(k4, sizeof k4, d4, sizeof d4,
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
  hmac_case(k6, sizeof k6, (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54,
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
  hmac_case(k6, sizeof k6,
            (const uint8_t *)"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.",
            152, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");

  CHECK(rg_crc32((const uint8_t *)"123456789", 9) == 0xcbf43926u, "crc32 check value");
  CHECK(rg_crc32((const uint8_t *)"본사 2층", strlen("본사 2층")) == 0xf0ca8889u, "site crc");
  CHECK(rg_crc32((const uint8_t *)"", 0) == 0, "crc empty");

  test_vectors(key);
  test_lengths(key);
  test_truncation(key);
  test_peers();

  if (fails) printf("%d checks failed\n", fails);
  else printf("rg_net tests ok\n");
  return fails != 0;
}