RANSOME — 랜섬웨어 조기 경보기 (한국어)
================================

이 프로그램은 인터넷이 없는 오래된 Windows PC 에서 랜섬웨어로 보이는 파일
변화를 일찍 알아채고 다음 조치를 화면으로 알려 줍니다. 경고만 합니다.
랜섬웨어를 스스로 멈추거나 치료하거나 파일을 되돌리지는 않습니다.

[시험판] 실제 Windows PC 에서는 아직 검증하지 않았습니다. 무해한 모의 행위로만
시험했습니다. 일하는 PC 에 넣기 전에 다른 PC 에서 먼저 써 보세요.

USB 나 CD 에서 시작하기
-----------------------
1. USB 메모리나 CD 를 넣고 RANSOME 폴더를 엽니다.
2. START.bat 을 두 번 누릅니다. 관리자 권한은 필요 없습니다.
3. 내 문서와 바탕 화면을 감시하며 휴대 실행으로 시작합니다.
   rg.ini 에 담당자 이름과 전화번호를 적어 두면 경고 화면에 함께 나옵니다.

USB 나 폴더를 한 번 점검하기
----------------------------
CHECK.bat 에 폴더나 드라이브를 끌어다 놓습니다. 두 번 누르고 드라이브 글자
(예: E)를 적어도 됩니다. 망가진 문서, 협박문, 문서인 척하는 실행 파일을 찾아
알려 줍니다. 보기만 하고 아무것도 지우거나 고치지 않습니다.

설치하기
--------
1. rg.ini 를 메모장으로 열어 담당자 이름과 전화번호를 적고 저장합니다.
   (CD 라면 RANSOME 폴더를 바탕 화면에 복사한 뒤 적습니다.)
2. INSTALL.bat 을 두 번 누릅니다. 관리자 권한을 한 번 묻습니다.
설치하면 %ProgramFiles%\Ransome 에 복사되고 로그인할 때 자동으로 시작합니다.
제거할 때는 UNINSTALL.bat 을 두 번 누릅니다.

낯선 파일 두 개가 보이면
------------------------
내 문서와 디스크 맨 위처럼 지켜보는 곳에 미끼 파일 !000_예산.xlsx 와
힣_보관.docx 가 생깁니다.
이 프로그램이 둔 것이고 바이러스가 아닙니다. 누군가 폴더를 통째로 바꾸는지
알아보려는 파일이라 엑셀이나 워드로는 열리지 않습니다. 그대로 두세요.
옮기거나 이름을 바꾸면 직접 한 일인지 작은 창으로 묻습니다.
두고 싶지 않으면 rg.ini 에서 canary=0 으로 바꿉니다.
USB 나 CD 로 실행했다면 끝낼 때, 설치했다면 제거할 때 스스로 지웁니다.

경고 단계
---------
0  정상 — 뚜렷한 랜섬웨어 징후가 없습니다.
1  주의 — 살펴볼 변화가 있습니다. 작업을 계속하기 전에 확인하세요.
2  경고 — 랜섬웨어 징후가 여럿입니다. 작업을 멈추고 담당자에게 알리세요.
3  위험 — 랜섬웨어일 가능성이 큽니다. 멈추고, 랜선과 USB 를 뽑고, 전화하세요.

이 프로그램은 랜섬웨어 자체를 막는 백신이 아닙니다. 경고를 보고 사람이
조치해야 합니다.


RANSOME — Ransomware early warning (English)
==================================

What it does
------------
This program watches old Windows PCs that are not on the Internet. It looks
for file changes that look like ransomware and shows what to do next. It only
warns. It does not stop ransomware by itself, remove it, or restore files.

[Test version] It has not been verified on real Windows PCs yet, only with
harmless simulated behaviour. Try it on a spare PC before a working one.

Starting from USB or CD
-----------------------
1. Insert the USB drive or CD and open the RANSOME folder.
2. Double-click START.bat. No administrator rights are needed.
3. It starts in portable mode and watches your Documents and Desktop folders.
   Put the contact name and phone number in rg.ini so they appear on warnings.

Checking a USB drive or folder once
-----------------------------------
Drop a folder or drive on CHECK.bat, or double-click it and type the drive
letter (for example E). It looks for damaged documents, ransom notes and
programs dressed up as documents. It only looks; nothing is deleted or changed.

Installing
----------
1. Open rg.ini in Notepad, write the contact name and phone number, and save.
   (From a CD, first copy the RANSOME folder to the desktop.)
2. Double-click INSTALL.bat. Windows asks for permission once.
It copies itself to %ProgramFiles%\Ransome and starts at logon. To remove it,
double-click UNINSTALL.bat.

If you see two unfamiliar files
-------------------------------
Two bait files, !000_예산.xlsx and 힣_보관.docx, appear in the places it watches,
such as Documents and the top of the disk. This program put them there. They
are not a virus. They show whether something is changing a whole folder, so
Excel and Word cannot open them. Please leave them alone. If you move or rename
them, a small window asks whether it was you.
To do without them, set canary=0 in rg.ini.
They are removed when you close the program (USB or CD) or uninstall it.

Warning levels
--------------
0  Normal  — no clear sign of ransomware.
1  Caution — some changes deserve a look. Check before continuing work.
2  Warning — several signs of ransomware. Stop work and tell the contact.
3  Danger  — ransomware is very likely. Stop, unplug the network and USB, call.

This is not an antivirus and does not stop ransomware by itself. A person must
act on the warning.