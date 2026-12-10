/* RGQ1 글 시험 */
#include <stdio.h>
#include <string.h>
#include "../rg_qrtext.h"

static int bad;
#define CHECK(c) do { if (!(c)) { printf("%s:%d: %s\n", __FILE__, __LINE__, #c); bad++; } } while (0)

static int utf8_ok(const char *s) {
  while (*s != '\0') {
    unsigned char c = (unsigned char)*s++;
    int more = c < 0x80u ? 0 : c >= 0xF0u ? 3 : c >= 0xE0u ? 2 : c >= 0xC2u ? 1 : -1;
    if (more < 0) return 0;
    while (more-- > 0) if (((unsigned char)*s++ & 0xC0u) != 0x80u) return 0;
  }
  return 1;
}
static int lines(const char *s) { int n = 0; for (; *s != '\0'; s++) n += *s == '\n'; return n; }

int main(void) {
  static const int32_t f124[9] = { 60, 55, 0, 25, 0, 0, 0, 0, 0 }, none[9] = { 0, -5, 0, 0, 0, 0, 0, 0, 0 }, all[9] = { 1, 1, 1, 1, 1, 1, 1, 1, 1 };
  char out[RG_QRTEXT_MAX + 1], big[400], want[400], head[128];
  rg_qrtext_in in = { 3, 2026, 12, 10, 9, 5, 37, 0x1A2B3C4Du, f124, "PC-01",
                      { "1 지금 멈추기 누르기(안 되면 전원 10초)", "2 랜선/외장하드/USB 뽑기", "3 다시 켜지 말고 담당자에게 전화" }, "061-000-0000" };
  size_t n;
  CHECK(rg_crc16("123456789", 9) == 0x29B1u);
  CHECK(rg_crc16("", 0) == 0xFFFFu);

  n = rg_qrtext(&in, out);
  (void)snprintf(head, sizeof head, "RG1 L3 2026-12-10 09:05 PC-01\nF:124 N:37 ID:1A2B3C4D");
  (void)snprintf(want, sizeof want, "%s C:%04X\n%s\n%s\n%s\n061-000-0000\n", head, rg_crc16(head, strlen(head)), in.act[0], in.act[1], in.act[2]);
  CHECK(strcmp(out, want) == 0);
  CHECK(n == strlen(want));

  in.fam = none; in.files = 0; in.id = 0xAu; in.level = 1;
  rg_qrtext(&in, out);
  CHECK(strstr(out, "\nF:0 N:0 ID:0000000A C:") != NULL);
  in.pc = "A\nB"; rg_qrtext(&in, out);
  CHECK(strstr(out, " A B\nF:") != NULL);

  /* 길이를 하나씩 늘려 가며 300 바이트, 글자 경계, 여섯 줄, CRC 를 확인한다 */
  in.fam = all; in.files = 4294967295u; in.id = 0xFFFFFFFFu;
  for (int korean = 0; korean < 2; korean++) for (size_t pc = 0; pc < 120; pc++) for (size_t tel = 0; tel < 120; tel += 7) {
    char a[400], b[400];
    size_t step = korean != 0 ? 3 : 1, full;
    const char *c;
    a[0] = b[0] = '\0';
    for (size_t i = 0; i < pc; i++) (void)memcpy(a + i * step, korean != 0 ? "가" : "a", step + 1);
    for (size_t i = 0; i < tel; i++) (void)memcpy(b + i * step, korean != 0 ? "나" : "1", step + 1);
    in.pc = a; in.contact = b;
    n = rg_qrtext(&in, out);
    CHECK(n <= RG_QRTEXT_MAX && n == strlen(out) && utf8_ok(out) && lines(out) == 6);
    c = strstr(out, " C:");
    CHECK(c != NULL);
    if (c != NULL) { (void)snprintf(big, sizeof big, " C:%04X\n", rg_crc16(out, (size_t)(c - out))); CHECK(strncmp(c, big, strlen(big)) == 0); }
    full = strlen(a) + strlen(b);
    in.pc = in.contact = "";
    if (full + rg_qrtext(&in, want) > RG_QRTEXT_MAX) CHECK(n > RG_QRTEXT_MAX - 3); /* 꼭 필요한 만큼만 줄인다 */
    else CHECK(n == full + strlen(want));
  }
  /* PC 이름을 먼저 줄이고 전화번호는 남긴다 */
  in.pc = "아주긴컴퓨터이름아주긴컴퓨터이름아주긴컴퓨터이름아주긴컴퓨터이름"; in.contact = "061-000-0000";
  rg_qrtext(&in, out);
  CHECK(strstr(out, "\n061-000-0000\n") != NULL);
  printf("qrtext: %s\n", bad != 0 ? "FAIL" : "ok");
  return bad != 0;
}
