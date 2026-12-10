#ifndef RG_SENSE_RULES_H
#define RG_SENSE_RULES_H
/* 프로세스·명령·연결 판정. 순수 C99, OS 머리글 없음. 글자는 UTF-16(uint16_t) 0 끝. */
#include <stdint.h>

#define RG_LOC_UNKNOWN 0
#define RG_LOC_SYSTEM 1
#define RG_LOC_PROGRAM_FILES 2
#define RG_LOC_USER 3
#define RG_LOC_TEMP 4
#define RG_LOC_REMOVABLE 5
#define RG_LOC_NETWORK 6

#define RG_PROC_SCRIPT_HOST 0x0100u
#define RG_PROC_LLM_RUNTIME 0x0200u

/* 드라이브 비트는 0=A … 25=Z. 포인터가 NULL 이면 그 자리는 모른다. */
typedef struct {
  const uint16_t *windows;          /* C:\Windows */
  const uint16_t *system;           /* C:\Windows\System32 */
  const uint16_t *program_files;    /* C:\Program Files */
  const uint16_t *program_files_x86;
  const uint16_t *user_profile;     /* 사용자 뿌리(C:\Users 등) */
  const uint16_t *temp;
  uint32_t removable_drives;
  uint32_t network_drives;
} rg_sense_dirs;

#define RG_CMD_DISK_LOCK 15 /* rg_event.h 와 같은 값 */

/* 복구 방해 명령 번호 1..15. 아니면 0. 15 는 디스크를 잠그거나 안전 모드로 시작하게 하는 명령. */
int rg_cmd_inhibit(const uint16_t *cmdline);

/* 위치 0..6 에 스크립트 호스트·LLM 런타임 비트를 더한 값. */
uint16_t rg_proc_kind(const uint16_t *image_path, const rg_sense_dirs *dirs);

/* LLM 이 쓰는 포트면 1. 11434·1234·8080 은 런타임 이름과 함께일 때만 센다(부르는 쪽이 확인). */
int rg_llm_port(uint16_t port);

#define RG_RANK_HIST 10
typedef struct {
  uint32_t pid;
  uint32_t age_s;
  int loc;
  uint16_t image[64];
  uint64_t wr_bytes[RG_RANK_HIST]; /* 1초 동안 쓴 바이트. 오래된 것부터 */
  uint8_t n_samples;               /* 0..RG_RANK_HIST */
} rg_rank_item;

typedef struct {
  uint32_t pid;
  uint32_t age_s;
  uint32_t wr_kbps;
  int loc;
  uint16_t image[64];
} rg_rank_out;

/* 자기 pid 와 시스템(위치 1, pid 0·4)을 빼고 쓰기 속도 순으로 최대 max_out 개. */
int rg_rank(const rg_rank_item *items, int n, uint32_t self_pid, rg_rank_out *out, int max_out);

#endif