#ifndef RG_HOST_H
#define RG_HOST_H
/* 에이전트 껍데기와 모듈 사이의 계약. 모든 함수는 주 스레드에서만 부른다. */
#include <windows.h>
#include <stdint.h>
#include "rg_feat.h"
#include "rg_score.h"
#include "rg_tick.h"

#define RG_MAX_ROOTS 32
#define RG_MAX_SUSPECTS 3
#define RG_EVAL_MS 250u   /* 점수 계산 간격 */

/* 에이전트 전체가 쓰는 틱(ms). 실제 에이전트는 GetTickCount 그대로(rg_tick_skew=0)이다.
   모의 호스트는 --tick-skew 로 밀어 켠 지 24.8일이 넘은 PC(틱 2^31 이상)를 흉내 내고,
   시험 빌드(--with ticktest)는 도는 중에 한 번 틱을 건너뛰어 오래 잠들었다 깬 PC 를 흉내 낸다 */
extern uint32_t rg_tick_skew;
uint32_t rg_tick(void);
#ifdef RG_WITH_TICKTEST
void rg_ticktest_arm(uint32_t at_ms, uint32_t by_ms); /* 지금부터 at_ms 뒤(원래 틱)에 by_ms 를 한 번 더한다 */
int rg_ticktest_done(void);                           /* 건너뛰었으면 1 */
#endif
#define RG_AUTO_STOP_MIN 10    /* auto_stop_sec 의 범위(초) */
#define RG_AUTO_STOP_MAX 3600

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
  int resident;       /* --resident: 설치된 상태. 뿌리를 안 주면 모든 고정 디스크 */
  int restarted;      /* --restarted: 감시 서비스가 다시 띄웠다 */
  int auto_stop_sec;  /* 0 끔. 3단계 경고 뒤 이만큼(초) 입력이 없으면 멈추기를 스스로 누른다 */
  int have_site_key, have_pin;
  unsigned char site_key[32];   /* 사내망 메시지 열쇠 */
  unsigned char pin_hash[32];   /* SHA-256(PIN UTF-8). 제거할 때 확인 */
  wchar_t lan_dest[64];         /* 비면 브로드캐스트. 있으면 그 IPv4 로만 보낸다 */
  wchar_t console[64];          /* 콘솔 주소 "IPv4:포트". 비면 사건 기록을 보내지 않는다 */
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
  int keep_on;            /* 1 이면 디스크를 잠그는 명령만 보이고 문서는 멀쩡함. 끄면 다시 못 열 수 있어 켜 두라고 안내한다 */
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

/* glue/gen/rg_model.c. 길이 0 이면 모델 없음 */
extern const unsigned char rg_model_blob[];
extern const uint32_t rg_model_len;
/* agent/svc 가 구현한다. 설치·제거·서비스 인자를 처리했으면 1 과 종료 값을 준다. 아니면 0 */
int rg_svc_cli(int argc, wchar_t **argv, int *exit_code);
/* agent/check 가 구현한다. --check 를 처리했으면 1 */
int rg_check_cli(int argc, wchar_t **argv, int *exit_code);

/* 아래는 agent/main 이 구현하고 모듈이 부른다 */
const rg_cfg *rg_host_cfg(const rg_host *h);
const rg_incident *rg_host_incident(const rg_host *h);
void rg_host_push(rg_host *h, const uint8_t ev[48]);
int rg_host_add_wait(rg_host *h, HANDLE w, rg_wait_cb cb, void *ctx);  /* 0 성공, -1 자리 없음 */
void rg_host_set_suspects(rg_host *h, const rg_suspect *s, int n);
void rg_host_add_caps(rg_host *h, int32_t caps);                       /* 특징 36 의 비트를 더한다 */
void rg_host_set_lan(rg_host *h, int state);
void rg_host_log(rg_host *h, const char *utf8_line);                   /* 줄바꿈 없이. --log-stdout 이면 표준 출력에도 */
int rg_host_path(const rg_host *h, int i, wchar_t out[MAX_PATH]);       /* i=0 이 가장 최근에 망가진 문서의 경로(최대 20). 있으면 1 */
void rg_host_note_cmd(rg_host *h, const wchar_t *cmdline);             /* 복구를 방해하는 명령줄을 적어 둔다(최대 5, 같은 것은 한 번) */
int rg_host_cmd(const rg_host *h, int i, wchar_t out[260]);            /* 있으면 1 */
const int32_t *rg_host_feat(const rg_host *h);                         /* 마지막 특징 40개 */
void rg_host_ack(rg_host *h);                                          /* "제가 하는 작업" */
void rg_host_clear(rg_host *h);                                        /* 관리자 해제 */
void rg_host_quit(rg_host *h, int code);
/* 글자 표(glue/gen/rg_strings.c). id 는 gen/rg_strings.h 의 RGS_* */
const wchar_t *rg_str(int id, int lang_en);
#endif
