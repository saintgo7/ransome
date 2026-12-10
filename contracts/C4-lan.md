### C4. 사내망 메시지 RGM1 — UDP 47821, 128바이트 고정

| 위치 | 형 | 이름 | 뜻 |
|---|---|---|---|
| 0 | 4바이트 | magic | `"RGM1"` |
| 4 | u8 | ver | 1 |
| 5 | u8 | type | 1 HEARTBEAT, 2 ALERT, 3 CLEAR, 4 AGENT_STOP, 5 TAMPER |
| 6 | u8 | level | 0..3 |
| 7 | u8 | flags | 1 = 시험용(개발 키·모의), 2 = 휴대 실행 |
| 8 | u32 | site_id | 사이트 이름 UTF-8 의 CRC-32 |
| 12 | 8바이트 | agent_id | SHA-256(기기 GUID + 설치 소금) 앞 8바이트 |
| 20 | u32 | boot_id | 에이전트 시작 때 무작위 |
| 24 | u32 | seq | 시작 뒤 1 부터 증가 |
| 28 | u32 | unix_time | 에이전트 시계(참고용, 믿지 않음) |
| 32 | u16 | fam_mask | 비트 0..8 = F1..F9 가 0 초과 |
| 34 | u16 | total | 점수 합 |
| 36 | u16 | mm_60 | 특징 9 |
| 38 | u16 | files_est | 주의 이후 망가진 문서 추정 수, 65535 포화 |
| 40 | u8 | os_code | 51 XP, 60 비스타, 61 7, 62 8, 63 8.1, 100 10·11, 0 모름 |
| 41 | u8 | src_caps | 특징 36 |
| 42 | u16 | agent_ver | 주×256 + 부 |
| 44 | 32바이트 | host | 컴퓨터 이름 UTF-8, 0 채움 |
| 76 | 36바이트 | note | 짧은 글(의심 실행 파일 이름 등) UTF-8, 0 채움. 문서 파일 이름 금지 |
| 112 | 16바이트 | mac | HMAC-SHA256(site_key 32바이트, 바이트 0..111) 앞 16바이트 |

- `lan_dest` 가 있으면 그 주소로만 보낸다(브로드캐스트가 막힌 망). 없으면 브로드캐스트.
- 보내기: 255.255.255.255 와 인터페이스별 지정 브로드캐스트. ALERT 는 0·1·3초, 이후 30초마다. HEARTBEAT 60초.
- 받기: 길이 128·magic·ver·mac 확인 뒤에만 해석. (agent_id, boot_id) 별로 seq 가 커질 때만 수용. 초당 20개 넘으면 버림.
- site_key 가 없으면(휴대 실행 기본) 보내지 않는다.
- `agent_id`: SHA-256(`HKLM\SOFTWARE\Microsoft\Cryptography` 의 MachineGuid UTF-8 + site_id 4바이트 LE) 앞 8바이트. GUID 를 못 읽으면 컴퓨터 이름으로 대신한다.
- CLEAR 는 관리자 해제로 단계가 0 이 될 때 세 번(0·1·3초). AGENT_STOP 은 정상 종료 때 한 번. TAMPER 는 특징 38 이 1 이상이 된 순간 세 번.
- 기준 바이트: `contracts/vectors/rgm1.json`.

```c
/* core/net/rg_sha256.h */
typedef struct { uint32_t h[8]; uint32_t len_lo, len_hi; uint8_t buf[64]; uint32_t n; } rg_sha256;
void rg_sha256_init(rg_sha256 *s);
void rg_sha256_update(rg_sha256 *s, const uint8_t *p, size_t n);
void rg_sha256_final(rg_sha256 *s, uint8_t out[32]);
void rg_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *p, size_t n, uint8_t out[32]);
uint32_t rg_crc32(const uint8_t *p, size_t n);
/* core/net/rg_msg.h */
typedef struct {
  uint8_t type, level, flags, os_code, src_caps, agent_id[8];
  uint32_t site_id, boot_id, seq, unix_time;
  uint16_t fam_mask, total, mm_60, files_est, agent_ver;
  char host[33], note[37];   /* 0 으로 끝난다 */
} rg_msg;
void rg_msg_put(uint8_t out[128], const rg_msg *m, const uint8_t key[32]);   /* host·note 는 UTF-8 글자 중간에서 자르지 않는다 */
int  rg_msg_get(const uint8_t *in, size_t n, const uint8_t key[32], rg_msg *m); /* 0 받음, -1 길이, -2 머리·판, -3 MAC, -4 값 범위 */
typedef struct { uint8_t agent_id[8]; uint32_t boot_id, seq, old_boot, t_ms; uint16_t burst; uint8_t used; } rg_peer;
typedef struct { rg_peer p[256]; } rg_peers;
int  rg_peers_accept(rg_peers *t, const rg_msg *m, uint32_t now_ms);  /* 1 새 소식, 0 재전송·한도 초과. 꽉 차면 가장 오래 조용한 칸을 바꾼다 */
```
