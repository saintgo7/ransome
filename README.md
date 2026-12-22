# 랜섬 경보기 (ransome)

인터넷이 없는 구형 Windows PC 에서 랜섬웨어로 보이는 파일 변경을 알아채고, 화면에 다음 조치를 크게 보여 주는 프로그램입니다.
기본은 경고만 합니다. 사람이 없을 때가 많은 PC 는 설치할 때 **자동 멈춤**을 켤 수 있습니다: '위험' 경고 뒤 60초 동안 아무도 키보드나 마우스를 쓰지 않으면 PC 를 최대 절전합니다.
랜섬웨어를 지우거나 파일을 되돌리지는 않습니다.

*English: an offline ransomware early-warning program aimed at old Windows PCs (XP SP3 to 11). It watches for file changes that look like ransomware and shows the next steps in large type. By default it only warns; on PCs often left alone it can hibernate the PC 60 seconds after a Danger warning if nobody touches it. Test version, checked only under wine, never on real Windows yet.*

**상태**: 개발 중. Windows 호환 환경(wine)에서 무해한 모의 행위로만 확인했고, **실제 Windows PC 에서는 아직 검증하지 않았습니다.**
말해도 되는 것과 안 되는 것은 [docs/CLAIMS.md](docs/CLAIMS.md) 에 근거와 함께 적어 둡니다.

소개와 체험: <https://ransome.abada.kr> · 콘솔 시연: <https://ransome.abada.kr/console/>

만든 곳: 아바다 주식회사 (ABADA) · 문의: <https://abada.kr/contact> · 보안 문제는 [SECURITY.md](SECURITY.md)

## 쓰는 방법

| 방법 | 하는 일 |
|---|---|
| USB·CD 에서 바로 | `RANSOME` 폴더의 `START.bat` 을 두 번 누름. 권한 필요 없음 |
| 설치 | `rg.ini` 에 담당자 이름과 전화번호를 적고 `INSTALL.bat` 을 두 번 누름. 로그인할 때마다 저절로 시작. 설치할 때 자동 멈춤을 켤지 묻는다(여러 대는 `INSTALL.bat --auto-stop yes` 또는 `no`) |
| 한 번 점검 | USB 나 폴더를 `CHECK.bat` 에 끌어다 놓음. 보기만 함 |
| 사내망 콘솔 | 최신 PC 한 대에서 `rg-console` 실행. 어느 PC 에서 경고가 떴는지 한 화면에서 봄 |
| 휴대폰 | 경고 화면의 QR 을 찍으면 인터넷 없이도 글로 조치가 나옴 |

## 어떻게 알아채나

이름이 아니라 **행동**을 봅니다. 사람이 만들었든 AI 의 도움으로 만들었든, 파일을 못 쓰게 하려면 파일을 바꿔야 하기 때문입니다.
문서의 속이 망가지는지, 미끼 파일이 바뀌는지, 안내문이 폴더마다 퍼지는지, 이름이 줄줄이 바뀌는지, 복구 수단을 지우는지를 1초 안팎의 간격으로 세어 점수를 냅니다.
점수표는 [contracts/C2b-score.md](contracts/C2b-score.md) 에 그대로 적혀 있고, 사이트의 시연도 같은 표로 계산합니다.

## 알려진 약점

- **자동 멈춤은 '위험'(3단계)에서만 셉니다.** '경고'(2단계)에 머무는 공격은 스스로 멈추지 않습니다. 공격 흉내 14종 가운데 이름을 바꾸지 않고 파일 속만 고쳐 쓰는 2종은 1분 30초 동안 '경고'에 머물렀습니다. 60초를 기다리는 동안에도 파일은 계속 망가집니다(1초에 38개면 멈출 때까지 2,300개 안팎). 최대 절전이 안 되는 PC 에서는 돌지 않고(관리자가 `stop_action=1` 을 고른 PC 는 대신 전원을 끔), 키보드·마우스 입력(공격 프로그램이 흉내 낸 입력 포함)이 있으면 취소됩니다. 잰 값은 [docs/LIMITS.md](docs/LIMITS.md).
- **미끼 파일을 옮기거나 이름을 바꾸면** 사람이 한 일이어도 작은 창으로 묻습니다. 그 질문에 답하지 않고 사진 일괄 보정, 문서 보안 머리 붙이기, 문서 암호 일괄 설정처럼 파일을 한꺼번에 고쳐 쓰면 **사람이 한 일에도 '경고'가 뜹니다**(51번 가운데 9번, 모두 2단계라 자동 멈춤은 돌지 않음). 지난 측정에서 한 번은 미끼를 옮겼는데도 질문이 뜨지 않았고 까닭은 찾지 못했습니다.
- **아주 빠른 공격**(초당 2,000개)은 경고 전에 1,000개 안팎을 잃습니다.
- **점수표와 문턱값이 공개돼 있습니다.** 공격자가 문턱 바로 아래로 움직이도록 만들 수 있습니다. 행동을 보는 방식의 한계이고, 숨겨서 지키지 않습니다.

## 폴더

| 폴더 | 내용 |
|---|---|
| `contracts/` | 부품 사이의 약속(사건, 특징, 점수, 메시지, 꾸러미 형식)과 화면 문구 원본 |
| `core/` | 판단하는 부분. 운영체제와 무관한 C99 |
| `agent/` | Windows 에이전트. 32비트 실행 파일 하나, 런타임 라이브러리 없음 |
| `console/` | 사내망 콘솔(Rust 서버, TypeScript 화면)과 휴대폰 안내 |
| `sim/` | 무해한 모의 행위와 일상 작업. **제품 꾸러미에 넣지 않음** |
| `model/`, `llm/` | 기기용 작은 모델과 콘솔용 분석 모델의 자료·학습·평가 |
| `rgpackaging/` | 서명된 USB·CD 꾸러미 |
| `site/`, `deploy/` | 공개 사이트와 배포 |
| `gates/` | 부품마다의 검사. `bash gates/<이름>.sh` |
| `docs/` | 주장 목록, 위협과 한계, 실기 시험 방법, 측정 결과 |

## 만들기

Linux 에서 `gcc-mingw-w64-i686`, wine, Python 3, Rust, Node 가 필요합니다.

```sh
bash tools/mk/agent.sh rgagent.exe --core detect --ui real --with sense,lan,svc,check
python3 tools/win-audit.py rgagent.exe          # XP 에 없는 함수를 부르지 않는지
python3 tools/campaign.py rgagent.exe out.json  # 공식 측정
python3 tools/pack.py build rgagent.exe out --version 1 --key <서명 열쇠>
```

## 보안 문제 알리기와 사용 조건

보안 문제는 [SECURITY.md](SECURITY.md) 의 방법으로 알려 주세요.
아직 라이선스를 정하지 않았습니다. 코드를 읽고 시험해 보는 것은 자유이지만, 쓰거나 고쳐서 다시 배포하려면 먼저 물어 주세요.
