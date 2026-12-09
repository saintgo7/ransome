### C1. 사건 기록 `rg_event` — 48바이트 고정

| 위치 | 형 | 이름 | 뜻·범위 |
|---|---|---|---|
| 0 | u32 | t_ms | GetTickCount 식 ms, 되감김 있음 |
| 4 | u8 | kind | 1 CREATE, 2 MODIFY, 3 DELETE, 4 RENAME(새 이름 기준), 5 OVERFLOW, 6 PROC_START, 7 PROC_EXIT, 8 CMD_INHIBIT, 9 NET_LLM, 10 USER_ACK, 11 SELF_TAMPER, 12 TICK |
| 5 | u8 | src | 1 RDCW, 2 SCAN, 3 USN, 4 ETW, 5 PROC, 6 NET, 7 SELF, 8 SIM |
| 6 | u16 | flags | 아래 비트 표 |
| 8 | u32 | dir_hash | 부모 폴더 전체 경로의 FNV-1a 32 |
| 12 | u32 | name_hash | 마지막 경로 요소의 FNV-1a 32 |
| 16 | u32 | stem_hash | 마지막 요소에서 마지막 확장자를 뗀 것의 해시(`a.docx.locked` → `a.docx`) |
| 20 | u32 | ext_hash | 마지막 확장자(점 제외)의 해시, 없으면 0 |
| 24 | u16 | ext_id | 마지막 확장자의 `ext.tsv` 번호, 모르면 0 |
| 26 | u16 | ext2_id | RENAME: 옛 이름의 마지막 확장자 번호. 그 밖: 끝에서 둘째 확장자 번호. 없으면 0 |
| 28 | u32 | size | 바이트, 0xFFFFFFFF 포화, 모르면 0 |
| 32 | u16 | ent_head | 첫 조각 엔트로피 Q8.8(0..2048), 표본 없음 0xFFFF |
| 34 | u16 | ent_max | 조각 최댓값 Q8.8, 표본 없음 0xFFFF |
| 36 | u32 | pid | 모르면 0 |
| 40 | u16 | aux | CREATE·MODIFY: 협박문 점수 0..100 / CMD_INHIBIT: 명령 번호 1..15 / NET_LLM: 포트 / PROC_START: 위치 0..6 + 0x100 스크립트 호스트 + 0x200 LLM 런타임 |
| 42 | u16 | seq | 순번(되감김) |
| 44 | u32 | rsv | 0 |

flags 비트: 0 SAMPLED, 1 MAGIC_BAD, 2 MAGIC_OK, 3 DOUBLE_EXT, 4 PREEXIST(생성 시각이 사건보다 600초 이상 앞), 5 CANARY, 6 DOC, 7 LOWENT, 8 TAIL_BAD, 9 EXCLUDED, 10 REMOVABLE, 11 SMALLTEXT(16384바이트 이하 글자 파일, 협박문 점수 계산함), 12 CANARY_BAD(미끼 해시 불일치), 13~15 = 0.
- 해시 정규화: 경로를 UTF-8 로, ASCII A~Z 만 소문자로, 구분자는 `\`, 끝 구분자 없음. FNV-1a 32(시작 2166136261, 곱 16777619). 기준값 `"a"` → 0xE40C292C, `"foobar"` → 0xBF9CF968.
- DOC·LOWENT 는 확장자 분류에서 온다: RENAME 은 옛 확장자, DOUBLE_EXT 는 안쪽 확장자, 그 밖은 마지막 확장자 기준. DOUBLE_EXT 이면 매직 검사도 안쪽 확장자로 한다.
- 위치 번호: 0 모름, 1 시스템, 2 Program Files, 3 사용자 프로필, 4 임시, 5 이동식, 6 네트워크.
- 기록 파일 `.rgl`: 머리 16바이트(`"RGL1"`, u16 버전 1, u16 기록 크기 48, u32 0, u32 0) 뒤에 기록 나열. 파일 이름은 들어가지 않는다(실제 PC 로그 수집 때 사생활 부담을 줄인다).
- `contracts/ext.tsv`: 번호 1~19 는 `rg_magic` 순서 고정(zip docx xlsx pptx hwpx jar doc xls ppt hwp msi pdf jpg jpeg png gif mp4 mov m4a). 20~ 는 txt csv rtf xml html htm bmp log ini sql dbf mdb accdb dwg psd cell show odt 7z rar mp3 avi wav tif eml pst. DOC = 1~5, 7~10, 12~26, 30~38. LOWENT = txt csv rtf xml html htm bmp log ini sql dbf.
