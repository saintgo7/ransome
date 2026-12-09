#ifndef RG_HOST_H
#define RG_HOST_H
/* 에이전트 껍데기와 모듈 사이의 계약. 모든 함수는 주 스레드에서만 부른다. */
#include <windows.h>
#include <stdint.h>
#include "rg_feat.h"
#include "rg_score.h"

#define RG_MAX_ROOTS 32
#define RG_MAX_SUSPECTS 3
#define RG_EVAL_MS 250u   /* 점수 계산 간격 */

/* rg.ini 와 실행 인자에서 온 설정. 글자는 모두 UTF-16, 0 으로 끝난다 */
typedef struct {
  wchar_t site_name[64], contact_name[64], contact_phone[32];
  wchar_t roots[RG_MAX_ROOTS][MAX_PATH];
  int nroots;
  wchar_t exclude[16][MAX_PATH];
  int nexclude;
  int lang_en;        /* 0 한국어, 1 영어 */
  int stop_action;    /* 0 최대 절전, 1 전원 끄기, 2 단추 없음 */
  int unplug_first;   /* 1 이면 뽑기를 먼저 안내 */
  int no_poweroff;    /* 1 이면 멈추기 단추를 숨긴다(설비 PC) */
  int canary;         /* 1 이면 미끼 파일을 놓는다 */
  int record_only;    /* 1 이면 화면을 띄우지 않고 기록만 한다 */
  int log_stdout;     /* --log-stdout */
  int dry_stop;       /* --dry-stop: 멈추기 단추가 실제로 끄지 않고 기록만 한다 */
  int lan_enable, lan_port;
  int preexist_sec;   /* 헌 파일로 보는 나이(초), 기본 600 */
  unsigned char known_magic[16][16];  /* 문서보안 제품이 씌우는 머리 */
  int known_magic_len[16], nknown_magic;
  int portable;       /* 1 이면 자기 폴더에 아무것도 쓰지 않는다 */
} rg_cfg;

typedef struct { uint32_t pid, age_s, wr_kbps; int loc; wchar_t image[64]; } rg_suspect;

/* 1단계 이상이 된 뒤의 사건 요약. 화면과 QR, 사내망 메시지가 함께 쓴다 */
typedef struct {
  uint32_t id;            /* 사건 번호. 0 이면 사건 없음 */
  int level;              /* 현재 단계 0..3 */
  SYSTEMTIME began;       /* 처음 1단계가 된 현지 시각 */
  uint32_t files_est;     /* 망가진 것으로 보이는 문서 수(추정) */
  int32_t fam[9];
  int nsus;
  rg_suspect sus[RG_MAX_SUSPECTS];
  int lan_sent;           /* 0 사용 안 함, 1 알림, -1 실패 */
} rg_incident;

typedef struct rg_host rg_host;
typedef void (*rg_wait_cb)(rg_host *h, void *ctx);
typedef struct {
  const char *name;
  int (*init)(rg_host *h);                 /* NULL 가능. 0 성공. 실패하면 그 모듈만 빠지고 나머지는 계속 돈다 */
  void (*tick)(rg_host *h, uint32_t now);  /* 약 250ms 마다. NULL 가능 */
  void (*on_verdict)(rg_host *h, const rg_verdict *v, const int32_t feat[RG_NFEAT]); /* 계산할 때마다. NULL 가능 */
  void (*shutdown)(rg_host *h);            /* NULL 가능 */
} rg_module;

/* glue/modules.c 의 등록 표. 마지막 칸은 NULL */
extern const rg_module *const rg_modules[];

/* 진입점(agent/main). 인자는 CommandLineToArgvW 결과 그대로 */
int rg_main(int argc, wchar_t **argv);

/* 아래는 agent/main 이 구현하고 모듈이 부른다 */
const rg_cfg *rg_host_cfg(const rg_host *h);
const rg_incident *rg_host_incident(const rg_host *h);
void rg_host_push(rg_host *h, const uint8_t ev[48]);
int rg_host_add_wait(rg_host *h, HANDLE w, rg_wait_cb cb, void *ctx);  /* 0 성공, -1 자리 없음 */
void rg_host_set_suspects(rg_host *h, const rg_suspect *s, int n);
void rg_host_add_caps(rg_host *h, int32_t caps);                       /* 특징 36 의 비트를 더한다 */
void rg_host_set_lan(rg_host *h, int state);
void rg_host_log(rg_host *h, const char *utf8_line);                   /* 줄바꿈 없이. --log-stdout 이면 표준 출력에도 */
void rg_host_ack(rg_host *h);                                          /* "제가 하는 작업" */
void rg_host_clear(rg_host *h);                                        /* 관리자 해제 */
void rg_host_quit(rg_host *h, int code);
/* 글자 표(glue/gen/rg_strings.c). id 는 gen/rg_strings.h 의 RGS_* */
const wchar_t *rg_str(int id, int lang_en);
#endif
