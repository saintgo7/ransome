#ifndef RG_AGENT_H
#define RG_AGENT_H
/* 에이전트 껍데기 내부 선언. 계약: contracts/C6-agent.md */
#include <windows.h>
#include <stdint.h>
#include "rg_host.h"
#include "rg_event.h"

#define RG_WAIT_MAX 63
#define RG_MODULE_WAITS 60
#define RG_PATH_MAXW 32768
#define RG_PATH_MAXU8 32768
#define RG_FULL_MAXW 16384
#define RG_PENDING_MAX 512
#define RG_PENDING_PATH 1024   /* UTF-8 바이트. MAX_PATH 길이의 한글 경로가 780 바이트다 */
#define RG_EVQ_MAX 512
#define RG_FILE_MAX 65536
#define RG_FILE_BUCKETS 4096
#define RG_DIR_SLOTS 8192
#define RG_SCAN_DEPTH 64
#define RG_SCAN_NAMEW 260
#define RG_CANARY_MAX (RG_MAX_ROOTS * 2 + 2)
#define RG_SAMPLE_PER_SEC 32
#define RG_SAMPLE_BYTES_SEC (1024u * 1024u)
#define RG_RECENT_MAX 256
#define RG_LOG_LINES 64
#define RG_LOG_LINE 256
#define RG_CAND_SLOTS 1024

#define RG_FILE_ATTRIBUTE_OFFLINE_ 0x00001000u
#define RG_FILE_ATTRIBUTE_RECALL_ 0x00400000u

/* mingw 는 -fdata-sections 에서 큰 무초기화 배열을 .data 에 넣어 실행 파일이 커진다. */
#if defined(__GNUC__)
#define RG_BSS __attribute__((section(".bss")))
#else
#define RG_BSS
#endif

typedef struct {
  wchar_t *path;          /* 뿌리 전체 경로(끝 구분자 없음, 드라이브 뿌리만 예외) */
  uint32_t path_len;
  HANDLE dir;
  HANDLE ev;
  OVERLAPPED ov;
  uint8_t *buf;           /* 64KB RDCW 버퍼 */
  int active;
  int fat;
  int removable;
  int remote;
  int exempt_exclude;
  uint32_t retry_at;
  uint32_t check_at;
  int ren_valid;
  int ren_skip_new;
  int ren_dir;
  int ren_canary;
  uint32_t ren_ms;
  uint16_t ren_len;
  char ren_old[RG_PENDING_PATH];
} rg_root;

typedef struct {
  int root;
  int slot;               /* 0·1 뿌리 맨 위, 2·3 내 문서 */
  int placed;
  int owned;              /* 1 이면 우리가 만든 미끼, 0 이면 있던 파일을 삼은 것 */
  int state;              /* 0 그대로, 1 내용 다름, 2 없음 */
  uint32_t hash;
  uint32_t size;
  wchar_t name[80];
} rg_canary;

typedef struct {
  uint8_t used;
  uint8_t kind;           /* CREATE 또는 MODIFY */
  uint8_t src;
  uint8_t root;
  uint8_t create_seen;
  uint8_t retried;
  uint8_t no_sample;
  uint32_t key;
  uint32_t first_ms, last_ms, retry_at;
  uint16_t path_len;
  char path[RG_PENDING_PATH];
} rg_pending;

typedef struct {
  uint32_t dir_hash, name_hash, stem_hash, ext_hash;
  uint32_t size;
  uint32_t mtime_sec;
  uint32_t created_sec;
  uint16_t ext_id, ext2_id;
  uint8_t root;
  uint8_t used;
  uint8_t seen;
  uint8_t pad;
  uint32_t next;
  uint32_t next_name;
} rg_file_ent;

typedef struct {
  HANDLE find;
  WIN32_FIND_DATAW fd;
  uint32_t dir_len;
  int active;
  wchar_t name[RG_SCAN_NAMEW];
} rg_scan_frame;

typedef struct {
  int active;
  int type;               /* 1 시작 훑기, 2 넘침 훑기 */
  int root;
  int depth;
  rg_scan_frame fr[RG_SCAN_DEPTH];
} rg_scan_job;

typedef struct { uint8_t type, root; } rg_scan_req;

typedef struct {
  HANDLE h;
  rg_wait_cb cb;
  void *ctx;
} rg_module_wait;

struct rg_host {
  rg_cfg cfg;
  rg_incident inc;
  rg_feat feat;
  rg_score score;
  rg_verdict verdict;
  int32_t feat_vec[RG_NFEAT];
  int have_model;
  const uint8_t *model;
  uint32_t model_size;
  int32_t model_q16;
  uint32_t caps;
  int elevated;
  int32_t susp_wr, susp_age, susp_loc;
  uint32_t seq;
  uint32_t events, dropped;
  uint32_t start_tick, last_self;
  int quit, quit_code, ready;
  int nroots, nroots_open;
  rg_root roots[RG_MAX_ROOTS];

  HANDLE post_ev;
  CRITICAL_SECTION post_cs;
  uint8_t post_q[256][RG_EVENT_SIZE];
  uint32_t post_head, post_tail;
  int post_overflow;

  rg_module_wait waits[RG_MODULE_WAITS];
  int nwaits;
  uint32_t handle_count;

  uint8_t evq[RG_EVQ_MAX][RG_EVENT_SIZE];
  uint32_t evq_n;

  rg_pending pend[RG_PENDING_MAX];
  rg_file_ent *files;
  uint32_t nfiles;
  uint32_t files_commit;
  int32_t file_bucket[RG_FILE_BUCKETS];
  int32_t name_bucket[RG_FILE_BUCKETS];
  uint64_t dir_slot[RG_DIR_SLOTS];

  rg_canary canaries[RG_CANARY_MAX];
  int ncanaries;
  int adopt_decoys;        /* 앞선 실행이 남긴 미끼를 우리 것으로 보고 끝날 때 지운다 */
  wchar_t docs[MAX_PATH];  /* 로그인한 사용자의 내 문서. 비었으면 뿌리에만 놓는다 */

  rg_scan_job scan;
  rg_scan_req scan_q[64];
  int scan_q_head, scan_q_n;
  int initial_pending;
  uint32_t canary_next_ms;
  int canary_check_idx;
  int canary_check_active;

  uint32_t sample_sec;
  uint32_t sample_n;
  uint32_t sample_bytes;
  struct { uint32_t a, b, ms; } recent[RG_RECENT_MAX];
  int recent_n;

  uint64_t cand_keys[RG_CAND_SLOTS];
  uint8_t cand_used[RG_CAND_SLOTS];
  uint32_t cand_count;
  uint64_t pend_keys[RG_CAND_SLOTS];
  uint8_t pend_used[RG_CAND_SLOTS];
  uint32_t pend_count;
  wchar_t paths[20][MAX_PATH];
  uint64_t path_keys[20];
  int npaths;
  wchar_t cmd[5][260];
  int ncmd;
  int disk_lock;  /* 이 사건에서 디스크를 잠그는 명령을 봄 */
  int damage;     /* 이 사건에서 문서가 망가진 증거를 봄(명령보다 먼저든 나중이든) */

  char log_ring[RG_LOG_LINES][RG_LOG_LINE];
  uint16_t log_len[RG_LOG_LINES];
  int log_head, log_count;

  wchar_t excl[24][MAX_PATH];
  int nexcl;
  wchar_t users[MAX_PATH];  /* 모든 사용자 폴더의 윗폴더 */
};

/* util.c */
int rg_utf8_from_w(const wchar_t *w, char *out, int cap);
int rg_path_to_u8(const wchar_t *w, char *out, int cap);
void rg_plain_path(wchar_t *dst, int cap, const wchar_t *src);
int rg_w_from_utf8(const char *s, wchar_t *out, int cap);
void rg_nt_path(wchar_t *dst, int cap, const wchar_t *src);
int rg_w_ieq(const wchar_t *a, const wchar_t *b);
int rg_w_under(const wchar_t *path, const wchar_t *prefix);
int rg_w_len(const wchar_t *s);
void rg_w_copy(wchar_t *d, int cap, const wchar_t *s);
int rg_w_join(wchar_t *d, int cap, const wchar_t *dir, const wchar_t *name);
uint32_t rg_fnv_bytes(const uint8_t *p, size_t n);
uint64_t rg_wall_ms(void);
uint32_t rg_wall_sec(void);
uint32_t rg_ft_sec(const FILETIME *ft);
int rg_preexist(rg_host *h, uint32_t created, int fat, uint32_t now_sec, int initial);
int rg_u32_dec(char *d, uint32_t v);
int rg_u64_dec(char *d, uint64_t v);
int rg_app(char *d, int pos, const char *s);
int rg_app_u32(char *d, int pos, uint32_t v);
int rg_app_u64(char *d, int pos, uint64_t v);
uint32_t rg_parse_u32(const wchar_t *s, int *ok);

/* logring.c */
void rg_log_init(rg_host *h);
void rg_out_line(rg_host *h, const char *line, int force_stdout);
void rg_out_ready(rg_host *h, uint32_t now);
void rg_out_level(rg_host *h, uint32_t now);
void rg_out_self(rg_host *h, uint32_t now);

/* cfg.c */
void cfg_defaults(rg_host *h);
int cfg_load(rg_host *h, const wchar_t *path);
void cfg_build_exclusions(rg_host *h);
int cfg_path_excluded(rg_host *h, int root, const wchar_t *path);

/* src_rdcw.c */
int rd_open_root(rg_host *h, int idx, const wchar_t *path);
void rd_watch_start(rg_host *h, int idx);
void rd_close_root(rg_host *h, int idx, int retry);
void rd_service(rg_host *h, int idx);
void rd_tick(rg_host *h, uint32_t now);
int rd_active_count(rg_host *h);

/* src_scan.c */
void scan_init(rg_host *h);
void scan_queue_initial(rg_host *h);
void scan_queue_overflow(rg_host *h, int root);
void scan_slice(rg_host *h, uint32_t now);
int scan_initial_done(rg_host *h);
void scan_dir_remember(rg_host *h, const wchar_t *path);
int scan_dir_known(rg_host *h, const wchar_t *path);
int file_pre_lookup(rg_host *h, uint32_t name_hash, uint32_t *created_sec, int *initial);
void file_carry(rg_host *h, int root, const char *old_u8, const char *new_u8);
int file_lookup_meta(rg_host *h, uint32_t dir_hash, uint32_t name_hash,
                     uint32_t *size, uint32_t *created_sec, int *initial);

/* sampler.c */
void sampler_init(rg_host *h);
void sampler_submit(rg_host *h, int root, const char *path_u8, int kind, int src, uint32_t now);
void sampler_flush_due(rg_host *h, uint32_t now);
void sampler_rename_flush(rg_host *h, int root, const char *old_u8, const char *new_u8, uint32_t now);
void sampler_flush_path(rg_host *h, const char *path_u8, uint32_t now);
void emit_delete(rg_host *h, int root, const char *path_u8, int src, uint32_t now);
void emit_rename(rg_host *h, int root, const char *old_u8, const char *new_u8, uint32_t now);
void emit_simple(rg_host *h, int root, const char *path_u8, int kind, int src, uint32_t now);
void emit_overflow(rg_host *h, uint32_t now);

/* canary.c */
void canary_place_root(rg_host *h, int root);
void canary_tick(rg_host *h, uint32_t now);
int canary_match_path(rg_host *h, int root, const wchar_t *path);
void canary_on_event(rg_host *h, int root, int idx, int kind, const wchar_t *path, uint32_t now);
void canary_root_closed(rg_host *h, int root);
void canary_shutdown(rg_host *h);
int canary_is_path(rg_host *h, int root, const wchar_t *path);

/* incident.c */
void incident_init(rg_host *h);
void incident_on_event(rg_host *h, const uint8_t ev[RG_EVENT_SIZE]);
void incident_track_path(rg_host *h, const char *path_u8, const rg_event *e);
void incident_level(rg_host *h, int new_level, uint32_t now);
void incident_advice(rg_host *h);
void incident_clear(rg_host *h);

/* main.c */
void eq_push(rg_host *h, const uint8_t ev[RG_EVENT_SIZE]);
void eq_flush(rg_host *h);
int rg_host_stop_action(rg_host *h, int dry);

#endif