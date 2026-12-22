# 보안 문제 알리기 / Reporting a security issue

이 프로그램은 **시험판**입니다. 실제 Windows PC 에서 검증하지 않았고, 꾸러미는 4판부터 아바다 주식회사의 배포용 열쇠로 서명합니다(3판까지는 개발용 열쇠, Windows 상용 코드 서명은 아직 없음).

- 경보기를 끄거나 속이는 방법, 꾸러미 서명을 우회하는 방법, 콘솔의 취약점을 찾으면 **공개 이슈로 올리지 말고** GitHub 의 비공개 취약점 신고(Security → Report a vulnerability)로 알려 주세요.
- 진짜 랜섬웨어 표본이나 실행 파일은 보내지 마세요. 재현 방법은 글로 충분합니다.
- 점수표와 문턱값(`contracts/C2b-score.md`)은 일부러 공개합니다. "문턱 바로 아래로 움직이면 늦게 알아챈다"는 알려진 한계(`docs/LIMITS.md` 「할 수 없는 것」)이고, 그보다 적은 비용으로 놓치게 하는 방법이면 알려 주세요.

This is a **test version**, never verified on real Windows, and packages are signed with ABADA's release key from version 4 on (development key up to version 3; no commercial Windows code signing yet).
Please report ways to disable or fool the alarm, bypass package signatures, or attack the console through GitHub's private vulnerability reporting (Security → Report a vulnerability), not as public issues. Do not send real ransomware samples; a written description of how to reproduce it is enough. The score table and thresholds (`contracts/C2b-score.md`) are public on purpose; staying just under them is a known limit (`docs/LIMITS.md`), so please tell us about any cheaper way to make it miss an attack.
