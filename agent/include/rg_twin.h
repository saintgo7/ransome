#ifndef RG_TWIN_H
#define RG_TWIN_H
#include <windows.h>
/* 그 세션에 다른 에이전트 프로세스가 정말 떠 있으면 1. 이름표(뮤텍스)는 아무 프로그램이나 먼저 만들 수 있어 그것만 믿지 않는다 */
int rg_twin_running(DWORD session);
#endif
