### C5. 그 밖의 계약(파일 이름과 핵심만. 전문은 `contracts/` 에 관리자가 쓴다)
- **표준 출력 줄**(시험이 읽는다, `--log-stdout`): `RG LEVEL <0..3> wall=<유닉스 ms> tick=<t_ms> total=<n> strong=<n> fam=<9개 쉼표>` / `RG SELF priv_kb=<n> cpu_ms=<n> io_kb=<n>` / `RG READY`. 모의기 정답 줄(`truth.jsonl`): `{"wall":<유닉스 ms>,"path_hash":<u32>,"op":"destroy"}`. 손실 수 = 첫 `RG LEVEL 2` 이상 줄의 wall 보다 앞선 destroy 수.
- **에이전트 모듈 틀**(뒤 파도가 기존 파일을 고치지 않고 새 폴더만 더하게 하는 장치, `core/include/rg_host.h`). 등록 표는 `agent/glue/modules.c`.
```c
typedef struct rg_host rg_host;
typedef void (*rg_wait_cb)(rg_host *h, void *ctx);
int      rg_host_add_wait(rg_host *h, HANDLE hnd, rg_wait_cb cb, void *ctx); /* 주 스레드 전용, 60개 이하 */
void     rg_host_emit(rg_host *h, const uint8_t ev[48]);                     /* 주 스레드 전용: 코어에 사건 넣기 */
int      rg_host_post(rg_host *h, const uint8_t ev[48]);                     /* 다른 스레드에서 안전: 256칸 잠금 큐, 넘치면 OVERFLOW 1건 */
uint32_t rg_host_now_ms(rg_host *h);
const wchar_t *rg_host_cfg(rg_host *h, const char *key);
void     rg_host_log(rg_host *h, const char *line);                          /* 표준 출력 줄과 기록 고리 */
int      rg_host_stop_action(rg_host *h, int dry);                           /* 멈추기 단추가 부른다. dry=1 이면 `RG STOP <방식>` 만 출력 */
typedef struct { const char *name;
                 int  (*init)(rg_host *h);                                   /* 0 성공. 실패하면 그 모듈만 빠진다 */
                 void (*tick)(rg_host *h, uint32_t now_ms);                  /* 1초마다 */
                 void (*on_verdict)(rg_host *h, const rg_verdict *v, const int32_t *feat); /* 단계가 바뀔 때와 2단계 이상에서 매 초 */
                 void (*shutdown)(rg_host *h); } rg_module;
extern const rg_module *const rg_modules[];                                  /* NULL 로 끝 */
```
  - **스레드 규칙**: 주 스레드 하나가 `MsgWaitForMultipleObjectsEx` 로 창 메시지 펌프와 대기 핸들을 함께 돈다(주 반복문은 W1-03 `agent/main/`). 모든 모듈 콜백과 창 프로시저는 주 스레드에서만 불린다. 화면 모듈(W1-04)은 `init` 에서 창 클래스만 등록하고 `on_verdict` 에서 창을 만든다 — 자체 메시지 반복문을 돌리지 않는다. 모듈은 스레드를 만들지 않는다. 예외는 블로킹 API 하나(ETW `ProcessTrace`)뿐이고 그 스레드는 `rg_host_post` 만 부른다. 콜백 하나는 50ms 안에 돌아와야 한다(파일 읽기는 조각 단위로 나눈다).
- **실행 인자**: `--portable <폴더…>`, `--install`, `--uninstall --pin <n>`, `--service`, `--ui`, `--check <경로>`, `--record-only`, `--log-stdout`, `--selftest`, `--version`.
- **설정 RGC1** `rg.ini`(UTF-8): `site_name, contact_name, contact_phone, lang, watch_roots, exclude, lan_enable, lan_port, canary, stop_action, order, no_poweroff, auto_stop_sec, pin_hash, record_only`.
- **사건 기록 RGI1**(JSON): `schema, incident_id, agent_id, host, os_code, wall, level, total, fam[9], feat[40], timeline[{dt_ms, level}], paths[≤20, 사용자 이름은 %U%], suspects[≤3 {image, pid, age_s, wr_kbps, loc}], cmds[≤5], caps, test_flag`.
- **QR 글 RGQ1**(UTF-8, 줄 끝 `\n`, 300바이트 이하): 1줄 `RG1 L<단계> <YYYY-MM-DD HH:MM> <PC 이름>` / 2줄 `F:<가족 숫자열> N:<문서 수> ID:<사건 16진 8자리> C:<CRC 16진 대문자 4자리>` / 3~5줄 조치 세 줄 / 6줄 담당자 번호. 가족 숫자열 = 점수가 0 보다 큰 가족 번호를 오름차순으로 붙인 것(F1·F2·F4 → `F:124`, 없으면 `F:0`). CRC = CRC-16/CCITT-FALSE(다항식 0x1021, 시작 0xFFFF, 반사 없음, 마지막 XOR 없음; `"123456789"` → 0x29B1), 대상은 1줄 첫 바이트부터 2줄의 ID 값 끝(` C:` 앞)까지.
- **꾸러미 RGB1**: `MANIFEST.txt`(줄마다 `sha256 크기 경로`, 첫 줄 `RGB1 version <n> key <DEV|REL>`) + `MANIFEST.sig`(Ed25519 64바이트).
- **콘솔 API**(`contracts/console-api.md`): `POST /api/incidents`(에이전트, `X-RG-MAC`), `GET /api/agents`, `GET /api/incidents`, `GET /api/incidents/{id}`, `POST /api/incidents/{id}/ack`, `GET /api/stream`(SSE), `POST /api/bundle/verify`, `POST /api/analyze/{id}` → RGA1, `POST /api/qr/decode`.
- **분석 출력 RGA1**(JSON): `verdict ∈ {ransom_likely, benign_likely, unclear}`, `benign_hypothesis ∈ {none, archive, backup, transcode, cleanup, install, drm, sync, other}`, `evidence[≤5]`(각 항목은 입력의 필드 이름을 인용), `summary_ko`(400자 이하), `next_steps[]`(고정 조치 번호), `confidence 0..100`.
- **Win32 허용 목록** `contracts/win32_allow.tsv`: `DLL, 함수, 최소 OS, 근거`. 여기 없는 가져오기는 게이트 실패. 추가는 관리자만.
