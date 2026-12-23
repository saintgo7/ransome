기척 콘솔 (시험판)
========================

같은 사내망의 최신 PC(64비트 Windows) 한 대에서 돌리는 프로그램입니다.
어느 PC 에서 경고가 떴는지 한 화면에서 봅니다. 인터넷은 필요 없습니다.
실제 Windows PC 에서는 아직 검증하지 않았습니다.

처음 켜기
---------
1. 이 폴더를 편한 곳에 풉니다.
2. 폴더의 주소 줄에 cmd 를 적고 Enter 를 누른 뒤 rg-console.exe 를 실행합니다.
3. 검은 창에 관리자 암호가 한 번만 나옵니다. 적어 두세요.
   암호를 잃으면 콘솔을 끄고 rg-data 폴더의 admin.json 을 지운 뒤 다시 켭니다.
4. 그 PC 의 브라우저에서 http://127.0.0.1:8478 을 엽니다.
검은 창을 닫으면 콘솔도 꺼집니다.

다른 PC 의 경고를 받기
----------------------
1. 콘솔 PC 의 방화벽에서 UDP 47821 을 사내망에만 엽니다.
2. 콘솔의 [설정·도움말] 에 나온 조각(site_key, lan_enable)을 각 PC 의 rg.ini 에
   넣고 그 PC 에서 INSTALL.bat 을 두 번 누릅니다. 1분 안에 현황에 나타납니다.
3. 자세한 사건 기록까지 받으려면 콘솔을 rg-console.exe --open-lan 으로 켜고,
   각 PC 의 rg.ini 에 console=콘솔 PC 의 IP:8478 을 적습니다.

알아 두기
---------
- 사내망 안에서만 쓰세요. 인터넷에 열어 두지 마세요.
- 소식은 위조를 막지만 암호화하지는 않습니다.
- site_key 를 가진 사람은 가짜 소식을 보낼 수 있습니다. 남에게 보이지 마세요.
- rg-console.exe --demo 로 켜면 지어낸 자료로 화면을 둘러볼 수 있습니다.
- 자료는 rg-data 폴더에만 있습니다. 지우려면 콘솔을 끄고 폴더를 지웁니다.


Gicheok console (test version)
===================================

Runs on one modern PC (64-bit Windows) on the local network and shows which PC
raised a warning. No Internet is needed. Not yet verified on real Windows PCs.

1. Unzip the folder, type cmd in its address bar, press Enter and run
   rg-console.exe.
2. The admin password appears once in that window. Write it down. If it is
   lost, stop the console, delete rg-data\admin.json and start it again.
3. Open http://127.0.0.1:8478 in a browser on that PC. Closing the black
   window stops the console.
4. To receive warnings, allow UDP 47821 from the local network only, then put
   the lines from [Setup and help] (site_key, lan_enable) into each PC's
   rg.ini and double-click INSTALL.bat there.
5. For full incident records, start it as rg-console.exe --open-lan and set
   console=<IP of the console PC>:8478 in each PC's rg.ini.

Use it only inside the local network. Messages are protected against forgery
but not encrypted. Anyone with the site_key can send false messages.
rg-console.exe --demo shows the screens with made-up data.

Terms of use: free for personal study, research, testing and hobby use (not
for business), and for non-profits, schools, public research bodies and
government institutions. A company or sole trader using it for business,
including protecting its own PCs, needs a separate agreement with ABADA
(아바다 주식회사). Full terms: LICENSES.txt (PolyForm Noncommercial 1.0.0).
Contact: abada.kr/contact
