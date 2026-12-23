### C2. 특징 벡터 RGF1 — `RG_NFEAT 40`, 전부 int32, 음수 없음
창: W10·W60 = `rg_window`(1초 칸). W600 = 60000ms 칸 10개 합. D24 = 3600000ms 칸 24개 합(둘 다 현재 칸 포함). U = EXCLUDED 아님, D = DOC. 나눗셈은 모두 내림.

**시간**: `rg_event_check` 가 거부한 사건은 시각까지 통째로 버린다. 시간은 `rg_feat_push` 의 t_ms 와 `rg_feat_vector` 의 now_ms 로만 흐른다. 지금까지 본 가장 늦은 시각보다 5000ms 이내로 이른 값은 과거 칸에 세고 시계를 되돌리지 않는다. 앞으로 2^31ms 미만으로 건너뛰면 그만큼 칸을 비운다. 그 밖(2^31 이상 앞 또는 5000ms 넘게 뒤)은 전체 초기화(`rg_feat_set_ctx` 의 값은 남긴다). 초기화를 일으킨 사건은 초기화 뒤의 첫 사건으로 센다. 칸 번호 = floor(초기화 뒤 첫 호출부터의 경과 ms ÷ 칸 길이). `rg_feat_vector` 는 시계만 전진시킨다.

**내용 파괴를 세는 법(BAD 규칙)**: 이미 있던 파일이 망가진 것만 센다. 특징 8~12, 18, 39 에 똑같이 적용한다.
- "헌 파일 사건" = PREEXIST 인 MODIFY 또는 RENAME → 조건이 맞으면 바로 센다.
- "새 파일 사건" = CREATE, 또는 PREEXIST 아닌 RENAME → 바로 세지 않고 새 파일 고리(512칸)에 조건 결과와 함께 둔다. DELETE·D·U 와 짝이 되는 순간 그 시각에 센다. 짝 = 60초 안에(어느 쪽이 먼저 오든) DELETE 의 (dir_hash, name_hash) 가 새 파일의 (dir_hash, stem_hash) 또는 (dir_hash, name_hash) 와 같은 것. DELETE 도 512칸 고리에 둔다. DELETE 는 바로, CREATE 는 300~1000ms 뒤에 오므로 칸이 적으면 빠른 공격에서 짝이 되기 전에 밀려난다(한계는 대략 512 ÷ CREATE 가 늦는 시간: 1초 늦으면 초당 약 500개, 0.3초면 약 1,700개. 그보다 빠르면 짝을 일부 잃는다). 짝 후보가 여럿이면 가장 최근에 넣은 것부터. 특징 22 도 같은 두 고리를 쓰되 짝 표시는 따로 둔다. 새 파일 한 칸, DELETE 한 칸은 한 번만 짝이 된다.
- PREEXIST 아닌 MODIFY 는 세지 않는다. 단 같은 (dir_hash, name_hash) 가 새 파일 고리에 있으면 그 칸의 조건 결과를 새 값으로 바꾼다.
- 같은 파일은 한 번만 센다: 파일 열쇠 = (dir_hash, DOUBLE_EXT 또는 ext_id=0 이면 stem_hash, 아니면 name_hash). 조건 종류(MAGIC_BAD, 고엔트로피, TAIL_BAD)마다 최근에 센 열쇠 64개 고리에 있으면 다시 세지 않는다.
- 고엔트로피 조건 = SAMPLED·LOWENT 이고 ent_max ≥ 1664, 분류 확장자가 bmp 이면 ent_max ≥ 1920.

| 번호 | 이름 | 정의 | 상한 |
|---|---|---|---|
| 0 | mod_doc_10 | MODIFY·D·U, W10 | 65535 |
| 1 | mod_doc_60 | 같음, W60 | 65535 |
| 2 | create_60 | CREATE·U | 65535 |
| 3 | delete_60 | DELETE·U | 65535 |
| 4 | rename_60 | RENAME·U | 65535 |
| 5 | dirs_60 | {MODIFY,DELETE,RENAME}·D·U 의 (dir_hash mod 64) 비트. 초마다 64비트 비트맵을 두고 `rg_window` 와 같은 칸 규칙으로 60초 OR 한 뒤 1 인 비트 수 | 64 |
| 6 | exts_60 | {MODIFY,DELETE}·D·U 의 (분류 확장자 mod 32) 비트. 세는 법은 5 와 같음 | 32 |
| 7 | overflow_60 | OVERFLOW | 65535 |
| 8 | mm_10 | BAD 규칙 · MAGIC_BAD · U, W10 | 65535 |
| 9 | mm_60 | 같음, W60 | 65535 |
| 10 | mm_600 | 같음, W600 | 65535 |
| 11 | mm_d24 | 같음, D24 | 65535 |
| 12 | hient_low_60 | BAD 규칙 · 고엔트로피 조건 · U, W60 | 65535 |
| 13 | sampled_60 | SAMPLED·U | 65535 |
| 14 | mm_permille_60 | 1000×mm_60 ÷ max(1, sampled_60) | 1000 |
| 15 | preexist_60 | {MODIFY,DELETE,RENAME}·D·U·PREEXIST | 65535 |
| 16 | preexist_permille_60 | 1000×preexist_60 ÷ max(1, {MODIFY,DELETE,RENAME}·D·U 수) | 1000 |
| 17 | ent_head_avg_60 | SAMPLED·U 의 ent_head 평균(Q8.8), 없으면 0 | 2048 |
| 18 | tail_bad_60 | BAD 규칙 · TAIL_BAD · U, W60 | 65535 |
| 19 | dblext_60 | DOUBLE_EXT·U·{CREATE,RENAME} | 65535 |
| 20 | newext_top_60 | {CREATE,RENAME}·U·ext_id=0·ext_hash≠0(확장자가 `tmp` 인 CREATE 는 뺀다. 문서를 저장하는 동안 잠깐 생기는 파일) 을 ext_hash mod 16 칸에 세어 60초 합의 최댓값 | 65535 |
| 21 | ren_doc2unk_60 | RENAME·U·D·ext_id=0 | 65535 |
| 22 | cdpair_60 | 새 파일 사건·U(ext_id=0 또는 DOUBLE_EXT)와 DELETE·D·U 가 (dir_hash, stem_hash)=(dir_hash, name_hash) 로 짝이 된 수. 뒤에 온 사건의 시각에 센다 | 65535 |
| 23 | canary_hit_600 | CANARY 이고 (MODIFY·CANARY_BAD 또는 RENAME), W600 | 65535 |
| 24 | canary_del_600 | CANARY·DELETE, W600 | 65535 |
| 25 | note_max_60 | {CREATE,MODIFY}·SMALLTEXT·U 의 aux 최댓값(초 칸 60개) | 100 |
| 26 | note_dirs_600 | aux≥40 인 SMALLTEXT·CREATE·U 를 name_hash 를 열쇠로 하는 4칸에 넣고 칸마다 (dir_hash mod 64) 비트맵을 쌓는다. 600초 동안 갱신이 없는 칸은 비우고, 꽉 차면 마지막 갱신이 가장 오래된 칸을 바꾼다. 살아 있는 칸의 비트 수 최댓값 | 64 |
| 27 | inhibit_600 | CMD_INHIBIT, W600 | 65535 |
| 28 | proc_new_60 | PROC_START | 65535 |
| 29 | script_host_60 | PROC_START·aux 0x100 | 65535 |
| 30 | llm_ind_600 | NET_LLM 또는 PROC_START·aux 0x200, W600 | 65535 |
| 31 | susp_wr_kbps | 의심 1위 프로세스 쓰기 KB/초(껍데기가 넣음), 모르면 0 | 1000000 |
| 32 | susp_age_s | 그 프로세스 나이(초), 모르면 86400 | 86400 |
| 33 | susp_loc | 그 실행 파일 위치 번호 | 6 |
| 34 | mod_kb_60 | MODIFY·D·U 의 size÷1024 합 | 2147483647 |
| 35 | ack_age_s | 마지막 USER_ACK 뒤 초, 없으면 86400 | 86400 |
| 36 | src_caps | 1 RDCW, 2 SCAN, 4 USN, 8 ETW 프로세스, 16 ETW 파일, 32 프로세스 훑기, 64 연결 표 | 127 |
| 37 | elevated | 관리자 권한 0·1 | 1 |
| 38 | tamper_600 | SELF_TAMPER, W600 | 65535 |
| 39 | hient_low_d24 | 특징 12 와 같은 조건, D24 | 65535 |

```c
#define RG_NFEAT 40
void rg_feat_init(rg_feat *f);                        /* rg_feat 는 머리글에 정의된 고정 크기 구조체(64KB 이하), malloc 없음 */
void rg_feat_push(rg_feat *f, const uint8_t ev[48]);
void rg_feat_set_ctx(rg_feat *f, int32_t wr_kbps, int32_t age_s, int32_t loc, int32_t src_caps, int32_t elevated);
void rg_feat_vector(rg_feat *f, uint32_t now_ms, int32_t out[RG_NFEAT]);
typedef struct { int32_t fam[9]; int32_t total; int32_t strong; int32_t level; } rg_verdict;
void rg_score_init(rg_score *s);
void rg_score_step(rg_score *s, uint32_t now_ms, const int32_t feat[RG_NFEAT], int have_model, int32_t model_q16, rg_verdict *out);
void rg_score_clear(rg_score *s);                     /* 관리자 해제 */
```
점수·단계 규칙은 3절 표가 계약이다(상수는 `core/detect/rg_score.c`).
