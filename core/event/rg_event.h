#ifndef RG_EVENT_H
#define RG_EVENT_H
/* 사건 기록 48바이트와 경로 분류. 계약: contracts/C1-event.md */
#include <stddef.h>
#include <stdint.h>

#define RG_EVENT_SIZE 48
#define RG_ENT_NONE 0xFFFFu

enum { RG_EV_CREATE = 1, RG_EV_MODIFY, RG_EV_DELETE, RG_EV_RENAME, RG_EV_OVERFLOW, RG_EV_PROC_START,
       RG_EV_PROC_EXIT, RG_EV_CMD_INHIBIT, RG_EV_NET_LLM, RG_EV_USER_ACK, RG_EV_SELF_TAMPER, RG_EV_TICK };
#define RG_CMD_DISK_LOCK 15 /* CMD_INHIBIT 의 aux: 디스크를 잠그거나 안전 모드로 시작하게 하는 명령 */
enum { RG_SRC_RDCW = 1, RG_SRC_SCAN, RG_SRC_USN, RG_SRC_ETW, RG_SRC_PROC, RG_SRC_NET, RG_SRC_SELF, RG_SRC_SIM };
enum { RG_F_SAMPLED = 0x0001, RG_F_MAGIC_BAD = 0x0002, RG_F_MAGIC_OK = 0x0004, RG_F_DOUBLE_EXT = 0x0008,
       RG_F_PREEXIST = 0x0010, RG_F_CANARY = 0x0020, RG_F_DOC = 0x0040, RG_F_LOWENT = 0x0080,
       RG_F_TAIL_BAD = 0x0100, RG_F_EXCLUDED = 0x0200, RG_F_REMOVABLE = 0x0400, RG_F_SMALLTEXT = 0x0800,
       RG_F_CANARY_BAD = 0x1000 };
#define RG_AUX_SCRIPT_HOST 0x0100u
#define RG_AUX_LLM_RUNTIME 0x0200u

typedef struct {
  uint32_t t_ms;
  uint8_t kind, src;
  uint16_t flags;
  uint32_t dir_hash, name_hash, stem_hash, ext_hash;
  uint16_t ext_id, ext2_id;
  uint32_t size;
  uint16_t ent_head, ent_max;
  uint32_t pid;
  uint16_t aux, seq;
} rg_event;

typedef struct {
  uint32_t dir_hash, name_hash, stem_hash, ext_hash;
  uint16_t ext_id;       /* 마지막 확장자 번호, 모르면 0 */
  uint16_t inner_ext_id; /* 끝에서 둘째 확장자 번호, 없거나 모르면 0 */
} rg_pathinfo;

void rg_event_put(uint8_t out[RG_EVENT_SIZE], const rg_event *e);
void rg_event_get(const uint8_t in[RG_EVENT_SIZE], rg_event *e);
/* 48바이트가 계약 범위 안이면 0, 아니면 음수 */
int rg_event_check(const uint8_t in[RG_EVENT_SIZE]);

/* path 는 UTF-8. 구분자는 '\\' 와 '/' 를 같게 본다. 해시는 ASCII 소문자·'\\' 구분자로 정규화한 FNV-1a 32 */
void rg_path_info(const char *path, rg_pathinfo *out);
uint32_t rg_hash_path(const char *path, size_t n);
uint16_t rg_ext_lookup(const char *ext, size_t n);
int rg_ext_is_doc(uint16_t id);
int rg_ext_is_lowent(uint16_t id);
/* 문서 종류를 정하는 확장자 번호(분류 확장자) */
uint16_t rg_event_class_ext(const rg_event *e);
/* 이름에서 오는 값과 flags(DOC, LOWENT, DOUBLE_EXT)를 채운다. RENAME 이면 old_path 필요, 그 밖에는 NULL.
   double_ext 는 rg_double_ext(path) 의 결과 */
void rg_event_set_path(rg_event *e, const char *path, const char *old_path, int double_ext);
#endif
