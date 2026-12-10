### C6. 에이전트 껍데기의 동작

말: "뿌리" = 감시할 폴더, "문서" = `ext.tsv` 의 doc 열이 1 인 확장자.

**실행 인자** (`agent/main` 이 해석한다)
- 인자 없이(파일을 두 번 눌러) 실행하면 로그인한 사용자의 내 문서와 바탕 화면을 `--portable` 로 감시한다. 같은 세션에 상주 에이전트가 이미 떠 있으면 조용히 0 으로 끝난다.
- `--portable <폴더> [폴더…]` 설치 없이 그 폴더들을 감시. 자기 실행 파일이 있는 폴더에는 아무것도 쓰지 않는다.
- `--log-stdout` 기록 줄을 표준 출력으로도 낸다. `--record-only` 화면 없이 기록만. `--dry-stop` 멈추기 단추가 실제로 끄지 않고 `RG STOP dry <hibernate|poweroff>` 만 남긴다.
- `--run-ms <n>` n 밀리초 뒤 스스로 끝난다(시험용). `--ini <파일>` 설정 파일. `--no-canary` 미끼를 놓지 않는다.
- `--resident` 설치된 상태로 상주한다. 폴더를 안 주면 모든 고정 디스크(`DRIVE_FIXED`)의 뿌리를 감시하고, 같은 세션에 이미 떠 있으면(이름 있는 뮤텍스 `Global\RansomeAgent-<세션 번호>`) 조용히 0 으로 끝난다. `--restarted` 가 함께 오면 시작할 때 `SELF_TAMPER` 사건 하나를 넣는다.
- `--selftest` 코어 자체 점검 뒤 `RG SELFTEST ok` 를 내고 0 으로 끝난다. `--version` 판 번호.
- 모르는 인자는 사용법을 내고 2 로 끝난다. 감시할 폴더가 하나도 열리지 않으면 `RG ERROR no-roots` 를 내고 3 으로 끝난다.

**표준 출력 줄** (UTF-8, 줄 끝 `\n`, 줄마다 바로 내보낸다)
- `RG READY roots=<n> tick=<t_ms>` 감시가 모두 걸리고 미끼까지 놓은 뒤 한 번.
- `RG LEVEL <0..3> wall=<유닉스 ms> tick=<t_ms> total=<n> strong=<n> fam=<F1,…,F9> files=<files_est>` 단계가 바뀔 때마다.
- `RG SELF priv_kb=<n> cpu_ms=<n> io_kb=<n> events=<n> dropped=<n> handles=<n>` 60초마다, 그리고 끝날 때.
- `RG ADVICE keep-on` 또는 `RG ADVICE stop` 화면이 권하는 다음 행동이 바뀔 때(아래 「다음 행동」).
- `RG UI …`, `RG STOP …`, `RG ERROR …`, `RG INFO …` 는 모듈이 남긴다.

**주 반복문**: 대기 핸들과 창 메시지를 한 스레드에서 처리한다(`MsgWaitForMultipleObjects`, 최대 63개). `tick` 은 약 250ms 마다, 점수 계산도 250ms 마다(`RG_EVAL_MS`). 오래 걸리는 일(파일 표본)은 한 번에 50ms 를 넘기지 않게 나눈다.

**변경 감지(RDCW)**: 뿌리마다 겹친 `ReadDirectoryChangesW`, 버퍼 64KB, 하위 폴더 포함, 거르개 = 파일 이름·폴더 이름·크기·마지막 쓰기·만든 시각. 공유 모드는 읽기·쓰기·삭제 모두 허용해 남의 작업을 막지 않는다. 0바이트로 끝나면 넘침 → `OVERFLOW` 사건 하나와 그 뿌리의 즉시 훑기. 뿌리가 사라지면 그 뿌리만 닫고 30초마다 다시 열어 본다. 폴더 자체의 변경 통지는 버린다.

**이름 변경**: `RENAMED_OLD_NAME` 과 바로 뒤의 `RENAMED_NEW_NAME` 을 묶어 `RENAME` 하나로 낸다(해시는 새 이름, `ext2_id` 는 옛 이름의 확장자). 새 이름만 오면 `CREATE`, 옛 이름만 오면 `DELETE`.

**내용 표본**: `CREATE`·`MODIFY` 는 같은 경로의 통지를 모아 마지막 통지 뒤 300ms 조용하면(길어도 첫 통지 뒤 1000ms) 사건 하나로 낸다. 그 사이 `CREATE` 가 있었으면 종류는 `CREATE`. `RENAME` 은 기다리지 않고 바로 내되, 대기 중인 같은 파일의 사건이 있으면 먼저 그 사건을 내보낸다(이름·확장자 필드는 옛 이름, 내용은 새 경로에서 읽는다). 표본은 `rg_sample_plan` 의 조각을 읽어 조각별 엔트로피, 머리 1024바이트의 `rg_ext_mismatch`, 16KB 이하 `txt html htm rtf` 와 확장자 없는 파일의 `rg_note_score` 를 얻는다. 같은 파일은 2초 안에 한 번만 표본한다. 단 `RENAME` 의 표본은 이 2초를 시작하지 않는다(이름부터 바꾸고 곧바로 내용을 바꾸는 공격이 그 사이에 숨지 못하게). 표본은 초당 32개, 1MB 까지이고 넘으면 `SAMPLED` 없이 사건만 낸다. 파일을 못 열면(공유 위반) 250ms 뒤 한 번 더 해 보고 그래도 안 되면 표본 없이 낸다. 0바이트 파일은 표본하지 않는다.
- `MAGIC_BAD` = `SAMPLED` 이고 불일치 1. `DOUBLE_EXT` 이면 안쪽 확장자로 검사한다. `MAGIC_OK` = 일치 0. 모름(-1)이면 둘 다 0. 머리가 `rg.ini` 의 `known_magic`(16진수, 쉼표로 16개까지, 하나에 4~16바이트) 가운데 하나로 시작하면 둘 다 0(문서보안 제품이 씌운 머리).
- `PREEXIST` = 파일을 만든 시각이 사건보다 `preexist_sec`(기본 600)초 이상 앞. 또는 감시를 시작할 때 이미 목록에 있던 파일이고 감시 시작 뒤 `preexist_sec` 이 지나지 않았을 때(시작 직후에도 헌 파일을 알아보기 위함). `RENAME` 은 새 이름 파일의 만든 시각으로 본다. 만든 시각이 지금보다 2분 넘게 앞이면(이 PC 의 시계가 늦음) 헌 파일로 본다. `DELETE` 는 알 수 없으므로 시작 때와 훑을 때 만든 파일 목록(이름 해시 → 만든 시각, 최대 65536개)에 `PREEXIST` 조건을 만족하면 1.
- `TAIL_BAD` 는 zip 계열(`zip docx xlsx pptx hwpx jar`)에서 머리는 맞는데 마지막 66KB 안에 끝 기록 `50 4B 05 06` 이 없을 때 1.

**미끼**: 뿌리마다 숨김 폴더 없이 보이는 파일 두 개를 놓는다. 이름은 사전 순서의 맨 앞과 맨 뒤가 되게 하고(`!000_예산.xlsx`, `힣_보관.docx`), 내용은 정확히 6144바이트: 처음 4바이트 `50 4B 03 04`, 위치 i=4..6121 은 `(i*31+7) mod 251`, 마지막 22바이트는 `50 4B 05 06` 뒤에 0 이 18개. 같은 이름·같은 내용의 파일이 이미 있으면 새로 놓지 않고 그것을 미끼로 삼는다(강제로 끝난 앞 실행이 남긴 것이므로 우리 것으로 보고 끝날 때 함께 치운다). 다른 내용의 파일이 있으면 절대 덮어쓰지 않고 이름 뒤에 `_2` 를 붙여 다시 해 본다. 미끼가 바뀌면 사건에 `CANARY`, 내용 해시가 다르면 `CANARY_BAD` 를 단다. 정상 종료 때 휴대 실행이면 우리가 놓은 미끼 가운데 내용이 그대로인 것만 지운다. 상주 실행은 미끼를 남겨 두고(로그오프마다 지우면 다른 사용자의 에이전트가 삭제로 본다) 제거할 때 설치 프로그램이 내용이 똑같은 것만 지운다. 폴더를 안 준 상주 실행은 디스크 맨 위와 함께 로그인한 사용자의 내 문서에도 미끼를 놓는다(일반 사용자는 C: 맨 위에 파일을 만들 수 없다). 읽기 전용 뿌리면 조용히 건너뛴다. 우리가 미끼를 놓고 지우는 통지는 사건으로 만들지 않는다.

**훑기(SCAN)**: 30초마다 미끼의 존재와 해시를 확인한다. 넘침 뒤에는 그 뿌리를 끝까지 열거해 목록과 달라진 파일을 `src=SCAN` 사건으로 낸다(한 번에 50ms 씩 나누어).

**사건 요약**: 단계가 0 에서 올라가면 사건 번호를 새로 만든다(무작위 32비트, 0 제외). `files_est` = 그 뒤 `MAGIC_BAD`, `CANARY_BAD`, 문서의 `DOUBLE_EXT` 이름 변경 가운데 하나라도 해당하는 서로 다른 파일 수(안쪽 이름 기준, 추정).

**다음 행동**: 기본은 멈추기 → 선 뽑기 → 전화. 명령 번호 15 를 보았고 문서가 망가진 증거가 없으면(F1 과 F4 가 모두 25 미만) 켜 둔 채 선을 뽑고 전화하라고 권하고, 멈추기 단추를 보이지 않으며 눌러도 듣지 않는다. 잠금 명령이 끝난 디스크는 다시 켤 때 열쇠를 요구할 수 있기 때문이다. 문서가 망가진 증거가 한 번이라도 나오면 그 사건이 끝날 때까지 멈추기를 권한다(평범한 랜섬웨어가 잠금 명령을 흉내 내어 멈추기 단추를 숨기지 못하게).
명령 번호 15 로 세는 것: `manage-bde` 의 `-on -lock -changekey -changepassword -changepin -forcerecovery -fr` 와 `-protectors -delete`, `bcdedit` 의 `safeboot`(`/deletevalue` 제외), 스크립트 호스트 명령줄의 `enable-bitlocker lock-bitlocker remove-bitlockerkeyprotector`, `win32_encryptablevolume` 의 열쇠 바꾸기. 세지 않는 것: 조회, 해제, `-protectors -disable`(BIOS 갱신이 쓴다), `-protectors -add`, `diskpart /s`(명령줄에 스크립트 이름만 보인다).

**화면의 입력**: 경고 화면이 뜰 때 어떤 단추도 골라 두지 않는다. 화면이 뜨기 전 30초 동안 입력이 없었으면 첫 입력은 화면을 깨우는 것으로만 쓴다. 막 뜬 화면에 들어온 누름은 500ms 동안 버리고, 글을 치던 중이면 1초 조용해진 뒤에야 Enter·Space·Esc 를 받는다. 2단계에서 멈추기가 전원 끄기(최대 절전을 못 쓰는 PC)이면 한 번 더 눌러야 한다. 2단계 이상의 경고는 단계가 0 이 되어도 사람이 닫을 때까지 남는다.

**같은 에이전트 확인**: 뮤텍스가 이미 있어도 같은 세션에 다른 `rgagent.exe` 가 실제로 없으면(서비스가 띄운 감시 서비스는 뺀다) 다른 프로그램이 이름을 차지한 것으로 보고 `SELF_TAMPER` 를 넣고 계속 돈다.

**제외**: 윈도 폴더, Program Files, ProgramData, 임시 폴더, 설정의 `exclude` 아래 경로와, 모든 사용자의 프로그램 자료 폴더(`AppData`, XP 는 `Application Data`·`Local Settings`), 디스크마다 휴지통과 시스템 폴더(`$Recycle.Bin`, `$Windows.~BT`, `$WinREAgent`, `RECYCLER`, `System Volume Information`)는 `EXCLUDED`. 프로그램이 종일 파일을 바꾸는 곳이라 세면 거짓 경고가 된다. 단 뿌리로 직접 지정한 폴더가 그 안에 있으면 제외하지 않는다.

**모델**: `rg_model_len` 이 0 이 아니면 시작할 때 `rg_tree_check` 로 확인하고, 맞으면 계산마다 `rg_tree_eval` 의 로짓을 `rg_score_step` 에 준다(`have_model` 1). 틀리면 `RG ERROR model` 을 한 번 남기고 모델 없이 돈다.

**설정 파일 `rg.ini`**: `[ransome]` 구역, UTF-8(BOM 허용). 열쇠 = C5 의 RGC1. `watch_roots`·`exclude` 는 `|` 로 나눈다. `site_key`·`pin_hash` 는 16진수 64자, `console` 은 `IPv4:포트`. 설정 파일은 `--ini`, 없으면 실행 파일 옆의 `rg.ini`. 틀린 값은 기본값으로 두고 `RG INFO ini <열쇠>` 를 남긴다. 값을 기록 줄에 쓰지 않는다(열쇠와 PIN 이 새지 않게).

**설치(agent/svc)**
- `--install [--ini <파일>]` (관리자 권한 필요): `%ProgramFiles%\Ransome` 에 실행 파일과 `rg.ini` 를 복사하고, `HKLM\...\Run` 에 `"<설치 경로>" --resident` 를 넣고, 감시 서비스 `RansomeGuard`(자동 시작, 실패하면 다시 시작)를 만들어 켠다. 다시 실행하면 새 판으로 바꾼다. 결과 줄 `RG INSTALL ok <경로>` 또는 `RG ERROR install <단계> <오류 번호>`(되돌릴 수 있는 것은 되돌린다).
- `--uninstall [--pin <PIN>]`: `pin_hash` 가 있으면 PIN 이 맞아야 한다(틀리면 `RG ERROR pin`, 종료 값 5). 서비스, Run 값, 폴더와 남은 미끼(내용이 똑같은 것만)를 지운다. 사건 기록 폴더는 남긴다.
- `--service`: 서비스 관리자가 부르는 진입. 5초마다 활성 콘솔 세션의 에이전트(뮤텍스 `Global\RansomeAgent-<세션 번호>` 로 확인)를 보고, 로그인한 사용자가 있는데 2번 연속 없으면 `CreateProcessAsUserW` 로 `--resident --restarted` 를 띄운다. 1시간에 10번까지. 서비스 자신은 문서 내용을 읽지 않는다(높은 권한으로 남의 파일을 해석하지 않는다).
- 사건 기록: 단계가 2 이상이 되면 RGI1(C10)을 `%ALLUSERSPROFILE%\Ransome\incidents\<사건 16진수>.json` 에 쓰고, 단계가 바뀌거나 30초마다 고친다(임시 파일에 쓰고 바꿔치기). 휴대 실행이면 쓰지 않는다. 최근 200개만 남긴다.

**빠른 점검(agent/check)** `--check <폴더> [--quiet]`: USB·폴더를 한 번 훑고 끝난다. 아무것도 지우거나 고치지 않는다. 찾은 것마다 `RG CHECK <종류> <경로>`, 끝에 `RG CHECK done files=<n> docs=<n> bad=<n> suspicious=<n>`. 종류: `autorun`(뿌리의 autorun.inf 가 파일), `double_ext`(문서 확장자 뒤에 실행 확장자. 예: `견적서.pdf.exe`), `hidden_exe`(숨김 또는 시스템 속성의 실행 파일), `lnk`(뿌리의 바로 가기가 cmd·powershell·wscript·mshta·rundll32 를 부르거나, 같은 이름의 숨긴 폴더가 있음), `note`(협박문 점수 70 이상), `damaged`(머리가 확장자와 다른 문서, `rg_ext_mismatch` 1), `spaces`(확장자 앞에 공백 5개 이상), `rlo`(이름에 U+202E). 실행 확장자: exe scr com pif bat cmd vbs vbe js jse wsf hta ps1 msi cpl. 종료 값: 0 이상 없음, 1 수상한 것 있음, 2 사용법, 3 폴더를 열 수 없음. 링크와 접합점은 따라가지 않는다. 파일 20만 개 또는 10분에서 멈추고 `RG CHECK limit` 을 남긴다. `--quiet` 가 아니면 결과를 창으로 보인다(`CHK_*`).
