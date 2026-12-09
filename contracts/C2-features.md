### C2. 특징 벡터 RGF1 — `RG_NFEAT 40`, 전부 int32, 음수 없음
창: W10·W60 = `rg_window`. W600 = 1분 칸 10개 합(현재 칸 포함). D24 = 1시간 칸 24개 합. 경과 시간은 `now_ms` 차분(uint32 뺄셈) 누적으로 세고, 2^31ms 이상 건너뛰면 전체 초기화. U = EXCLUDED 아님, D = DOC.

| 번호 | 이름 | 정의 | 상한 |
|---|---|---|---|
| 0 | mod_doc_10 | MODIFY·D·U, W10 | 65535 |
| 1 | mod_doc_60 | 같음, W60 | 65535 |
| 2 | create_60 | CREATE·U | 65535 |
| 3 | delete_60 | DELETE·U | 65535 |
| 4 | rename_60 | RENAME·U | 65535 |
| 5 | dirs_60 | {MODIFY,DELETE,RENAME}·D·U 사건이 60초 안에 닿은 칸 수, 칸 = dir_hash mod 64 | 64 |
| 6 | exts_60 | {MODIFY,DELETE}·D·U, 칸 = ext_id mod 32 | 32 |
| 7 | overflow_60 | OVERFLOW | 65535 |
| 8 | mm_10 | MAGIC_BAD·U·{CREATE,MODIFY,RENAME}, W10 | 65535 |
| 9 | mm_60 | 같음, W60 | 65535 |
| 10 | mm_600 | 같음, W600 | 65535 |
| 11 | mm_d24 | 같음, D24 | 65535 |
| 12 | hient_low_60 | SAMPLED·U·LOWENT·ent_max≥1920 | 65535 |
| 13 | sampled_60 | SAMPLED·U | 65535 |
| 14 | mm_permille_60 | 1000×mm_60 ÷ max(1, sampled_60) | 1000 |
| 15 | preexist_60 | {MODIFY,DELETE,RENAME}·D·U·PREEXIST | 65535 |
| 16 | preexist_permille_60 | 1000×preexist_60 ÷ max(1, {MODIFY,DELETE,RENAME}·D·U 수) | 1000 |
| 17 | ent_head_avg_60 | SAMPLED·U 의 ent_head 평균(Q8.8), 없으면 0 | 2048 |
| 18 | tail_bad_60 | TAIL_BAD·U | 65535 |
| 19 | dblext_60 | DOUBLE_EXT·U·{CREATE,RENAME} | 65535 |
| 20 | newext_top_60 | {CREATE,RENAME}·U·ext_id=0·ext_hash≠0 을 ext_hash mod 16 칸에 세어 60초 합의 최댓값 | 65535 |
| 21 | ren_doc2unk_60 | RENAME·U·D·ext_id=0 | 65535 |
| 22 | cdpair_60 | DELETE·D·U 가운데 (dir_hash, name_hash)가 앞선 60초 안 CREATE·U(ext_id=0 또는 DOUBLE_EXT)의 (dir_hash, stem_hash)와 같은 것. CREATE 는 64칸 고리에 보관 | 65535 |
| 23 | canary_hit_600 | CANARY 이고 (MODIFY·CANARY_BAD 또는 RENAME), W600 | 65535 |
| 24 | canary_del_600 | CANARY·DELETE, W600 | 65535 |
| 25 | note_max_60 | {CREATE,MODIFY}·SMALLTEXT·U 의 aux 최댓값(초 칸 60개) | 100 |
| 26 | note_dirs_600 | aux≥40 인 SMALLTEXT·CREATE 를 이름 4칸(가장 오래된 칸 교체)에 넣고, 칸마다 dir_hash mod 64 비트맵. 600초 안 활성 칸의 비트 수 최댓값 | 64 |
| 27 | inhibit_600 | CMD_INHIBIT, W600 | 65535 |
| 28 | proc_new_60 | PROC_START | 65535 |
| 29 | script_host_60 | PROC_START·aux 0x100 | 65535 |
| 30 | llm_ind_600 | NET_LLM 또는 PROC_START·aux 0x200, W600 | 65535 |
| 31 | susp_wr_kbps | 의심 1위 프로세스 쓰기 KB/초(껍데기가 넣음), 모르면 0 | 1000000 |
| 32 | susp_age_s | 그 프로세스 나이(초), 모르면 0 | 86400 |
| 33 | susp_loc | 그 실행 파일 위치 번호 | 6 |
| 34 | mod_kb_60 | MODIFY·D·U 의 size÷1024 합 | 2147483647 |
| 35 | ack_age_s | 마지막 USER_ACK 뒤 초, 없으면 86400 | 86400 |
| 36 | src_caps | 1 RDCW, 2 SCAN, 4 USN, 8 ETW 프로세스, 16 ETW 파일, 32 프로세스 훑기, 64 연결 표 | 127 |
| 37 | elevated | 관리자 권한 0·1 | 1 |
| 38 | tamper_600 | SELF_TAMPER, W600 | 65535 |
| 39 | rsv | 0 | 0 |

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
점수·단계 규칙은 3절 표가 계약이다(`contracts/rules.h` 상수).
