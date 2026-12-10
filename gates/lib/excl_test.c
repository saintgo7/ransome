/* 제외 폴더 판단 시험: 프로그램이 종일 바꾸는 곳은 세지 않고, 문서가 있는 곳은 센다. */
#include "cfg.c"
#include <stdio.h>

static rg_host H;
void rg_out_line(rg_host *h, const char *line, int force) { (void)h; (void)line; (void)force; }
void rg_host_log(rg_host *h, const char *line) { (void)h; (void)line; }

int wmain(void) {
  static const struct { const wchar_t *p; int want; } T[] = {
    { L"C:\\users\\kim\\AppData\\Local\\Google\\a.ldb", 1 },
    { L"C:\\USERS\\다른 사람\\appdata\\Roaming\\x.log", 1 },
    { L"C:\\users\\kim\\Application Data\\x.ini", 1 },
    { L"C:\\users\\kim\\Local Settings\\x.ini", 1 },
    { L"C:\\ProgramData\\Vendor\\x.log", 1 },
    { L"D:\\$RECYCLE.BIN\\S-1-5\\$R1.docx", 1 },
    { L"C:\\RECYCLER\\x.doc", 1 },
    { L"D:\\System Volume Information\\x", 1 },
    { L"C:\\users\\kim\\Documents\\AppData\\a.docx", 0 },
    { L"C:\\users\\kim\\AppDataOld\\a.docx", 0 },
    { L"C:\\users\\kim\\Desktop\\a.docx", 0 },
    { L"C:\\users\\AppData\\a.docx", 0 },
    { L"D:\\$정산\\a.xlsx", 0 },
    { L"D:\\업무\\$정산.xlsx", 0 },
    { L"D:\\RECYCLER 정리\\a.xlsx", 0 },
  };
  int i, bad = 0;
  cfg_build_exclusions(&H);
  for (i = 0; i < (int)(sizeof T / sizeof T[0]); i++)
    if (cfg_path_excluded(&H, -1, T[i].p) != T[i].want) { printf("틀림 %d (%d 이어야 함)\n", i, T[i].want); bad = 1; }
  {
    /* 헌 파일인지: 생긴 지 preexist_sec 이 지났거나, 생성 시각이 앞날(이 PC 시계가 늦음)이면 헌 것 */
    static const struct { uint32_t created, now; int fat, initial, want; } P[] = {
      { 1000, 1600, 0, 0, 1 }, { 1001, 1600, 0, 0, 0 }, { 1002, 1600, 1, 0, 1 }, { 1003, 1600, 1, 0, 0 },
      { 1720, 1600, 0, 0, 0 }, { 1721, 1600, 0, 0, 1 }, { 4000000000u, 1600, 0, 0, 1 }, { 1600, 1600, 0, 1, 1 }, { 0, 1600, 0, 0, 0 },
    };
    H.cfg.preexist_sec = 600;
    for (i = 0; i < (int)(sizeof P / sizeof P[0]); i++)
      if (rg_preexist(&H, P[i].created, P[i].fat, P[i].now, P[i].initial) != P[i].want) { printf("헌 파일 판단 틀림 %d\n", i); bad = 1; }
  }
  if (!bad) puts("제외 폴더와 헌 파일 판단 ok");
  return bad;
}
