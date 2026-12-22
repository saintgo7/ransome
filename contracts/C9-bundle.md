### C9. 서명된 꾸러미 RGB1 과 USB·CD 배치

**목록** `MANIFEST.txt`(UTF-8, LF): 첫 줄 `RGB1 version <정수> key <DEV|REL>`, 다음 줄부터 `<sha256 16진수 64자> <크기> <경로>`. 경로는 `/` 구분, ASCII 만, 사전 순서, `MANIFEST.*` 는 넣지 않는다. 금지: 절대 경로, `..`, 빈 요소, `\`, `:`, 제어 문자, 같은 경로(대소문자 무시) 두 번.
**서명** `MANIFEST.sig`: `MANIFEST.txt` 바이트 전체의 Ed25519 서명 64바이트. 공개 열쇠는 `contracts/pubkey.h` 의 DEV 와 REL(REL 이 0 으로 차 있으면 아직 없음).
**검증 순서**: 서명 → 첫 줄과 열쇠 종류 → 경로 규칙 → 파일마다 크기와 SHA-256 → 목록에 없는 파일. 하나라도 어긋나면 전체 거부. `version` 이 지금 설치된 것보다 작으면 거부.

**USB·CD 배치**
```
RANSOME/
  rgagent.exe          에이전트(휴대 실행)
  rg.ini               담당자 이름과 전화번호를 적는 설정
  START.bat            내 문서와 바탕 화면을 감시하며 휴대 실행(ASCII 만, 관리자 권한 요구 없음)
  CHECK.bat            끌어다 놓은 폴더나 드라이브를 한 번 점검(--check)
  INSTALL.bat          설치(--install. 관리자 권한은 프로그램이 스스로 한 번 묻는다)
  UNINSTALL.bat        제거(--uninstall)
  LICENSES.txt         이 프로그램의 사용 조건(`LICENSE.md`)과 가져다 쓴 공개 소프트웨어의 허가 글(`tools/notices.py` 가 모은 것)
  MANIFEST.txt MANIFEST.sig
  guide/guide.html     오프라인 안내
  guide/print.html     인쇄용 한 장
  README.txt           ko/en 안내(UTF-8 BOM. 옛 메모장 때문에 글 파일과 배치 파일은 모두 CRLF)
autorun.inf/           같은 이름의 빈 폴더(안에 `KEEP.TXT` 하나). 자동 실행 웜이 같은 이름 파일을 만들지 못하게 한다
```
`tools/pack.py build <에이전트.exe> <출력 폴더> --version N --key <비밀 열쇠 파일>` 이 폴더와 `ransome-usb-<N>.zip`, `ransome-<N>.iso`(xorriso, Joliet)를 만든다. `tools/pack.py verify <폴더|zip>` 은 위 순서로 검증한다. 모의기(`sim/`)는 어떤 꾸러미에도 넣지 않는다. 비밀 열쇠는 저장소 밖에만 둔다.
