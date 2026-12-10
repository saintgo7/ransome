# 랜섬 경보기 (ransome)

인터넷이 없는 구형 Windows PC 에서 랜섬웨어로 보이는 파일 변경을 알아채고, 화면에 다음 조치를 크게 보여 주는 프로그램입니다.
경고만 합니다. 랜섬웨어를 멈추거나 지우거나 파일을 되돌리지 않습니다.

**상태**: 개발 중. Windows 호환 환경(wine)에서 무해한 모의 행위로만 확인했고, **실제 Windows PC 에서는 아직 검증하지 않았습니다.**
말해도 되는 것과 안 되는 것은 [docs/CLAIMS.md](docs/CLAIMS.md) 에 근거와 함께 적어 둡니다.

소개와 체험: <https://ransome.abada.co.kr> · 콘솔 시연: <https://ransome.abada.co.kr/console/>

## 쓰는 방법

| 방법 | 하는 일 |
|---|---|
| USB·CD 에서 바로 | `RANSOME` 폴더의 `START.bat` 을 두 번 누름. 권한 필요 없음 |
| 설치 | `rg.ini` 에 담당자 이름과 전화번호를 적고 `INSTALL.bat` 을 두 번 누름. 로그인할 때마다 저절로 시작 |
| 한 번 점검 | USB 나 폴더를 `CHECK.bat` 에 끌어다 놓음. 보기만 함 |
| 사내망 콘솔 | 최신 PC 한 대에서 `rg-console` 실행. 어느 PC 에서 경고가 떴는지 한 화면에서 봄 |
| 휴대폰 | 경고 화면의 QR 을 찍으면 인터넷 없이도 글로 조치가 나옴 |

## 어떻게 알아채나

이름이 아니라 **행동**을 봅니다. 사람이 만들었든 AI 의 도움으로 만들었든, 파일을 못 쓰게 하려면 파일을 바꿔야 하기 때문입니다.
문서의 속이 망가지는지, 미끼 파일이 바뀌는지, 안내문이 폴더마다 퍼지는지, 이름이 줄줄이 바뀌는지, 복구 수단을 지우는지를 1초 안팎의 간격으로 세어 점수를 냅니다.
점수표는 [contracts/C2b-score.md](contracts/C2b-score.md) 에 그대로 적혀 있고, 사이트의 시연도 같은 표로 계산합니다.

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
