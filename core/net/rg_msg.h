#ifndef RG_MSG_H
#define RG_MSG_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint8_t type, level, flags, os_code, src_caps, agent_id[8];
  uint32_t site_id, boot_id, seq, unix_time;
  uint16_t fam_mask, total, mm_60, files_est, agent_ver;
  char host[33], note[37];   /* 0 으로 끝난다 */
} rg_msg;

void rg_msg_put(uint8_t out[128], const rg_msg *m, const uint8_t key[32]);   /* host·note 는 UTF-8 글자 중간에서 자르지 않는다 */
int  rg_msg_get(const uint8_t *in, size_t n, const uint8_t key[32], rg_msg *m); /* 0 받음, -1 길이, -2 머리·판, -3 MAC, -4 값 범위 */

typedef struct {
  uint8_t agent_id[8];
  uint32_t boot_id, seq, old_boot, t_ms;
  uint16_t burst;
  uint8_t used;
} rg_peer;
typedef struct { rg_peer p[256]; } rg_peers;
int  rg_peers_accept(rg_peers *t, const rg_msg *m, uint32_t now_ms);  /* 1 새 소식, 0 재전송·한도 초과. 꽉 차면 가장 오래 조용한 칸을 바꾼다 */
#endif