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
  if (!bad) puts("제외 폴더 ok");
  return bad;
}
