#ifndef RG_TWIN_H
#define RG_TWIN_H
#include <windows.h>
/* 다른 에이전트 프로세스가 정말 떠 있는가. 이름표(뮤텍스)는 아무 프로그램이나 먼저 만들 수 있어 그것만 믿지 않는다 */
enum {
  RG_TWIN_SAME_FILE, /* 그 세션에, 우리와 같은 실행 파일로 */
  RG_TWIN_SAME_NAME, /* 그 세션에, rgagent.exe 라는 이름으로(USB 로 켠 것이 설치된 것을 알아보려고) */
  RG_TWIN_ANYWHERE   /* 어느 세션에든 rgagent.exe 라는 이름으로 */
};
int rg_twin_running(DWORD session, int how);
#endif
