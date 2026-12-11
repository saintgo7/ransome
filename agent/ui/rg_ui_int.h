#ifndef RG_UI_INT_H
#define RG_UI_INT_H
/* 화면 모듈 안에서만 쓰는 선언 */
#include "rg_host.h"
#include "qrcodegen.h"

#define RG_UI_QR_MAXVER 13

enum { VIEW_NONE, VIEW_ASK, VIEW_AFTER, VIEW_FULL, VIEW_STRIP };
enum { ASK_FILES, ASK_CMD, ASK_LOCK }; /* 파일 변경, 복구를 막는 명령만, 디스크를 잠그는 명령 */
enum { HIT_NONE, HIT_STOP, HIT_HIDE, HIT_SHOW, HIT_YES, HIT_NO, HIT_CLOSE, HIT_COUNT };

/* 화면에 나갈 내용. 바뀌었는지 memcmp 로 견주므로 만들기 전에 0 으로 지운다 */
typedef struct {
  int level, lang_en;
  int stop, unplug_first; /* stop 0 이면 멈추기 단추 없음 */
  int ask;                /* 무엇을 물을지: ASK_* */
  int pressed;            /* 멈추기를 누른 뒤 */
  int sure;               /* 한 번 더 누르면 전원이 꺼진다고 알리는 중 */
  int quiet;              /* 움직임이 멎어 닫아도 되는 때 */
  wchar_t why[192], call[256], suspect[256], when[24];
  wchar_t autostop[160];   /* 자동 멈춤까지 남은 시간이나 취소됨. 비면 없음 */
  int lan;                /* RGS_LAN_* */
  char qr_text[304];
  uint8_t qr[qrcodegen_BUFFER_LEN_FOR_VERSION(RG_UI_QR_MAXVER)];
} rg_ui_view;

/* 그린 자리. 누를 곳을 찾고 겹침을 검사할 때 쓴다 */
typedef struct { RECT hit[HIT_COUNT], band, body, side, foot; } rg_ui_rects;

typedef struct { HDC dc; int w, h, scale, focus, down, draw; } rg_ui_canvas;

void rg_ui_make_view(const rg_cfg *c, const rg_incident *inc, int level, int pressed, rg_ui_view *v);
/* 자동 멈춤 줄: left > 0 이면 남은 초, -1 취소됨, -2 스스로 멈췄다가 다시 켜짐, 0 없음 */
void rg_ui_auto_text(rg_ui_view *v, int left);
void rg_ui_font_init(void);
/* mode 의 화면을 놓고(draw 이면 그리고) 필요한 크기를 돌려준다. 1 이면 w×h 안에 모두 들어감 */
int rg_ui_render(const rg_ui_canvas *cv, int mode, const rg_ui_view *v, rg_ui_rects *r, SIZE *need);
/* 전체 화면에서 모두 들어가는 가장 큰 배율(%). limit 을 넘지 않는다 */
int rg_ui_fit(HDC dc, int w, int h, const rg_ui_view *v, int limit);

void rg_ui_pcname(wchar_t *out, DWORD cap);
/* 실제로 멈추기를 해 본다. 최대 절전에서 깨어난 뒤면 1. may_cut 0 이면 전원 끄기(저장 안 한 작업을 잃음)로 넘어가지 않는다 */
int rg_ui_stop(rg_host *h, int may_cut);
/* 멈추기가 최대 절전이 아니라 전원 끄기가 되는 PC 면 1 */
int rg_ui_stop_cuts(const rg_cfg *c);
#endif
