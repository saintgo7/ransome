### C8. 사내망 콘솔

현대 PC 한 대에서 도는 실행 파일 하나(`rg-console`). 인터넷을 쓰지 않는다. 화면 파일은 실행 파일 안에 들어 있다.

**실행**: `rg-console [--data <폴더>] [--http <주소:포트>] [--udp <포트>] [--demo] [--open-lan] [--model <주소>] [--model-timeout <초>]`(모델은 C10). 기본은 `--http 127.0.0.1:8478`, `--udp 47821`. `--open-lan` 일 때만 0.0.0.0 에 연다. 처음 뜰 때 데이터 폴더에 `site.key`(무작위 32바이트, 본인만 읽기)와 관리자 암호(무작위 12자, 화면에 한 번만 표시, 저장은 소금 친 해시)를 만든다. `--demo` 는 데이터 폴더를 쓰지 않고 정해진 모의 자료를 보이며 모든 응답에 `"demo": true` 를 넣는다.

**로그인**: `POST /api/login {"password"}` → 무작위 세션 쿠키(`HttpOnly; SameSite=Strict`, 12시간). 틀리면 401, 같은 주소에서 1분에 5번 틀리면 429. `/api/incidents` 의 POST(에이전트), `/api/health`, 정적 파일, `/guide` 만 로그인 없이 된다. 상태를 바꾸는 요청은 `Origin` 이 있으면 자기 주소와 같아야 한다.

**UDP**: RGM1(C4)만 받는다. 길이·magic·ver·mac 을 확인한 뒤 해석하고, (agent_id, boot_id) 별로 seq 가 커질 때만 받는다. 새 boot_id 는 받되 같은 agent 의 이전 boot_id 로 돌아가면 버린다. 에이전트마다 초당 20개까지.

**상태**: `ok`(최근 생존 신호), `caution`(1), `warning`(2), `danger`(3), `silent`(180초 동안 소식 없음), `stopped`(AGENT_STOP 을 받고 끝남). `silent` 가 되면 사건 줄 `silence` 를 남긴다. 마지막 단계가 2 이상이던 PC 가 조용해지면 화면에서 맨 위에 둔다.

**API**(JSON, 시각은 유닉스 ms)
- `GET /api/health` → `{"ok":true,"version","demo"}`
- `GET /api/agents` → `[{"agent_id","host","os","level","state","total","fam_mask","files_est","mm_60","agent_ver","portable","test","last_seen","first_seen","note"}]`
- `GET /api/incidents?limit=100&before=<id>` → `[{"id","agent_id","host","opened","updated","level","state":"open|acked|closed","files_est","fam_mask","summary"}]`
- `GET /api/incidents/{id}` → 위 항목 + `"report"`(RGI1 또는 null), `"timeline":[{"at","kind","level","text"}]`, `"analysis"`(RGA1 또는 null)
- `POST /api/incidents` 에이전트의 RGI1. 머리글 `X-RG-MAC` = HMAC-SHA256(site_key, 본문) 의 16진수 64자. 256KB 까지. 이미 있는 `incident_id` 면 고친다 → 200 `{"id"}`. MAC 이 틀리면 401.
- `POST /api/incidents/{id}/ack {"note"}`, `POST /api/incidents/{id}/close {"note"}` → 200
- `GET /api/stream` SSE. `event: agent` 와 `event: incident`, data 는 위 항목 하나
- `POST /api/bundle/verify` zip 본문(64MB 까지) → `{"ok","version","key":"DEV|REL|UNKNOWN","problems":[{"path","kind"}]}`. kind: `missing extra hash size signature key traversal duplicate rollback autorun hidden shortcut`
- `POST /api/qr/decode` png·jpeg·bmp(12MB 까지) → `{"text","parsed":{"level","time","host","fam","files","id","crc_ok"}}`. 없으면 422
- `POST /api/analyze/{id}` → RGA1. 분석기가 없으면 틀 설명(`"source":"template"`)
- `GET /api/key` 로그인 뒤 에이전트 설정 조각(`rg.ini` 에 넣을 `site_name`, `site_key` 16진수, `lan_enable=1`)
- 오류는 `{"error":"<영문 코드>","message":"<한국어 한 줄>"}`.

**저장**: SQLite(`console.db`, WAL). 에이전트 소식은 마지막 상태만, 사건과 시간표는 1년. 글자 값은 모두 화면에 글자로만 나간다(HTML 로 해석하지 않는다).

**화면 파일**: `console/web/dist/**` 를 실행 파일 안에 넣는다(`include_dir`). `/` → `index.html`, `/guide` → `guide.html`. 모든 응답에 `Content-Security-Policy: default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`. 단 `guide.html` 은 한 파일짜리라 안에 든 코드와 모양의 해시(`sha256-…`)를 시작할 때 계산해 그 응답의 정책에만 더한다.

**로그인 뒤 다시 시작**: 세션은 메모리에만 둔다(다시 켜면 다시 로그인). 사건과 PC 목록은 남는다.
