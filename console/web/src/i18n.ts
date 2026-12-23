import { pick, type Lang, type Pair } from './core/words';

const KEY = 'rg.lang';

export function remember(key: string, value: string): void {
  try { localStorage.setItem(key, value); } catch { /* 저장이 막혀 있어도 화면은 돈다 */ }
}
export function recall(key: string): string {
  try { return localStorage.getItem(key) ?? ''; } catch { return ''; }
}

let lang: Lang = recall(KEY) === 'en' ? 'en' : 'ko';
export const currentLang = (): Lang => lang;
export function setLang(l: Lang): void {
  lang = l;
  remember(KEY, l);
}
export const p = (pair: Pair): string => pick(pair, lang);

const T = {
  app: ['기척', 'Gicheok'],
  demo_band: ['시연 자료', 'Demo data'],
  demo_more: ['실제 PC 가 아니고, 눌러도 저장되지 않습니다.', 'These are not real PCs and nothing you press is saved.'],
  nav: ['주 메뉴', 'Main menu'],
  nav_board: ['PC 현황', 'PCs'],
  nav_incidents: ['사건', 'Incidents'],
  nav_qr: ['QR 읽기', 'Read QR'],
  nav_bundle: ['꾸러미 검사', 'Check bundle'],
  nav_help: ['설정·도움말', 'Help'],
  open_count: ['열린 사건 {n}건', '{n} open'],
  to_main: ['본문으로 건너뛰기', 'Skip to content'],

  conn_ok: ['연결됨', 'Connected'],
  conn_wait: ['연결 중', 'Connecting'],
  conn_lost: ['연결 끊김', 'Disconnected'],
  lost_long: ['콘솔 서버와 연결이 끊겼습니다. 아래 내용은 {t} 기준입니다. 자동으로 다시 연결합니다.', 'Lost the console server. What you see is from {t}. Reconnecting automatically.'],
  lost_never: ['콘솔 서버가 답하지 않습니다. 자동으로 다시 연결합니다.', 'The console server is not answering. Reconnecting automatically.'],
  lost_do: ['콘솔 프로그램이 켜져 있는지 확인해 주세요.', 'Check that the console program is running.'],
  retry: ['지금 다시 연결', 'Reconnect now'],

  sound_hint: ['소리 켜기', 'Turn sound on'],
  sound_why: ['한 번 눌러야 위험 알림 소리가 납니다.', 'Press once so the danger alarm can sound.'],
  sound_on: ['소리 켜짐', 'Sound on'],
  sound_off: ['소리 꺼짐', 'Sound off'],
  sound_stop: ['소리 멈추기', 'Stop the sound'],
  ring: ['{h}: 위험 단계입니다', '{h}: danger'],
  ring_more: ['{h} 외 {n}대: 위험 단계입니다', '{h} and {n} more: danger'],
  title_danger: ['위험 {n}대', '{n} in danger'],

  login_title: ['콘솔 로그인', 'Console sign-in'],
  login_pass: ['관리자 암호', 'Admin password'],
  login_go: ['로그인', 'Sign in'],
  login_hint: ['암호는 콘솔을 처음 켤 때 그 PC 화면에 한 번 보입니다. 콘솔을 다시 켜면 다시 로그인합니다.', 'The password is shown once, on the console PC, the first time the console starts. Restarting the console signs you out.'],
  login_bad: ['암호가 맞지 않습니다. 대소문자를 확인해 주세요.', 'Wrong password. Check upper and lower case.'],
  login_many: ['여러 번 틀려서 잠시 받지 않습니다. 1분 뒤에 다시 해 주세요.', 'Too many tries. Wait one minute and try again.'],
  login_guide: ['경고가 뜬 PC 앞이라면 로그인하지 말고 조치 안내를 여세요.', 'In front of a PC with a warning? Skip sign-in and open the guide.'],
  guide_open: ['조치 안내 열기', 'Open the guide'],

  loading: ['불러오는 중입니다.', 'Loading.'],
  slow: ['응답이 늦습니다. 조금 더 기다려 주세요.', 'This is taking longer than usual. Please wait.'],
  err_net: ['콘솔 서버가 답하지 않습니다. 콘솔 프로그램이 켜져 있는지 확인해 주세요.', 'The console server is not answering. Check that it is running.'],
  err_slow: ['콘솔 서버의 답이 너무 늦습니다. 잠시 뒤 다시 해 주세요.', 'The console server took too long. Try again shortly.'],
  err_bad: ['콘솔 서버가 읽을 수 없는 답을 보냈습니다(번호 {s}). 다시 해 보고, 계속되면 콘솔을 다시 켜 주세요.', 'The console server sent an unreadable answer (code {s}). Try again; if it continues, restart the console.'],
  err_404: ['찾는 사건이 없습니다.', 'There is no such incident.'],
  err_413: ['파일이 너무 큽니다.', 'The file is too large.'],
  again: ['다시 해 보기', 'Try again'],

  st_danger: ['위험', 'Danger'],
  st_warning: ['경고', 'Warning'],
  st_caution: ['주의', 'Caution'],
  st_silent: ['소식 없음', 'Silent'],
  st_stopped: ['종료됨', 'Stopped'],
  st_ok: ['이상 없음', 'Normal'],
  after_silent: ['{l} 뒤 소식 끊김', 'Silent after {l}'],
  after_stopped: ['{l} 뒤 종료됨', 'Stopped after {l}'],

  board_need: ['지금 볼 PC {n}대', '{n} PCs need attention'],
  board_need0: ['지금 볼 PC 가 없습니다', 'No PC needs attention'],
  board_need0_more: ['주의, 경고, 위험이 뜬 PC 가 여기에 나타납니다.', 'PCs with a caution, warning or danger appear here.'],
  board_rest: ['나머지 PC {n}대', 'Other PCs: {n}'],
  board_none: ['아직 연결된 PC 가 없습니다', 'No PC is connected yet'],
  board_none_more: ['PC 에 기척을 설치하고 이 콘솔의 열쇠를 넣으면 1분 안에 나타납니다.', 'Install Gicheok on a PC with this console’s key and it appears within a minute.'],
  board_how: ['PC 추가하는 법', 'How to add a PC'],
  board_find: ['PC 이름 찾기', 'Find a PC'],
  board_nofind: ['찾는 조건에 맞는 PC 가 없습니다.', 'No PC matches.'],
  board_filter: ['상태로 골라 보기', 'Filter by state'],
  board_clear: ['모두 보기', 'Show all'],
  board_more: ['{n}대 더 보기', 'Show {n} more'],
  count_pc: ['{n}대', '{n}'],
  go_see: ['그 PC 로 가서 켜져 있는지 확인하세요. 꺼져 있으면 켜지 말고 둡니다.', 'Go to that PC. If it is off, leave it off.'],
  go_see_stop: ['경고 뒤에 프로그램이 끝났습니다. 누가 끝냈는지 그 PC 에서 확인하세요.', 'The program ended after a warning. Find out at that PC who ended it.'],
  no_signs: ['평소와 다른 파일 변경이 있습니다', 'Unusual file changes'],
  files_est: ['망가진 문서 약 {n}개', 'About {n} damaged documents'],
  files_0: ['망가진 문서는 아직 없습니다', 'No damaged documents so far'],
  last_seen: ['마지막 소식 {t}', 'Last heard {t}'],
  see_incident: ['사건 보기', 'Open incident'],
  see_pc: ['PC 정보', 'PC details'],
  test_flag: ['시험용', 'Test'],
  portable: ['휴대 실행', 'Portable'],

  ago_now: ['방금', 'just now'],
  ago_s: ['{n}초 전', '{n}s ago'],
  ago_m: ['{n}분 전', '{n} min ago'],
  ago_h: ['{n}시간 전', '{n} h ago'],
  ago_d: ['{n}일 전', '{n} d ago'],
  ago_none: ['기록 없음', 'unknown'],

  pc_os: ['Windows', 'Windows'],
  pc_ver: ['프로그램 판', 'Program version'],
  pc_first: ['처음 연결', 'First seen'],
  pc_last: ['마지막 소식', 'Last heard'],
  pc_total: ['지금 점수', 'Score now'],
  pc_files: ['망가진 문서(추정)', 'Damaged documents (estimate)'],
  pc_note: ['PC 가 보낸 글', 'Note from the PC'],
  pc_id: ['기기 번호', 'Device number'],
  pc_run: ['실행 방식', 'Runs as'],
  pc_installed: ['설치', 'Installed'],
  pc_incidents: ['이 PC 의 사건', 'Incidents on this PC'],
  pc_noinc: ['불러온 사건 가운데 이 PC 의 것은 없습니다.', 'None of the loaded incidents belong to this PC.'],
  close: ['닫기', 'Close'],
  unknown: ['모름', 'Unknown'],
  points: ['{n}점', '{n}'],

  inc_title: ['사건', 'Incidents'],
  inc_none: ['기록된 사건이 없습니다', 'No incidents recorded'],
  inc_none_more: ['PC 에서 주의 이상의 알림이 뜨면 여기에 남습니다.', 'An alert of caution or higher on any PC is recorded here.'],
  inc_none_f: ['불러온 사건 가운데 이 상태인 것이 없습니다.', 'None of the loaded incidents are in this state.'],
  inc_all: ['전체', 'All'],
  inc_open: ['확인 전', 'Open'],
  inc_acked: ['확인함', 'Seen'],
  inc_closed: ['닫음', 'Closed'],
  inc_more: ['이전 사건 더 보기', 'Load older incidents'],
  inc_loaded: ['{n}건을 불러왔습니다.', '{n} loaded.'],
  inc_back: ['사건 목록', 'All incidents'],
  inc_no: ['사건 번호 {n}', 'Incident {n}'],
  inc_opened: ['시작', 'Started'],
  inc_updated: ['마지막 변화', 'Last change'],
  inc_print: ['한 장으로 인쇄', 'Print one page'],
  inc_test: ['시험용 프로그램이 보낸 사건입니다. 실제 피해가 아닐 수 있습니다.', 'Sent by a test build. It may not be real damage.'],

  d_what: ['무슨 일이 있었나', 'What happened'],
  d_noreport: ['PC 가 아직 자세한 기록을 보내지 않았습니다. 사내망 신호에 담긴 내용만 보입니다.', 'The PC has not sent its full record yet. Only the network signal is shown.'],
  d_steps: ['할 일', 'What to do'],
  d_steps_from: ['분석 결과에 따른 순서입니다.', 'Order taken from the analysis.'],
  d_steps_base: ['단계에 따른 기본 순서입니다.', 'Standard order for this level.'],
  d_steps_save: ['표시는 이 브라우저에만 남습니다.', 'Ticks are kept in this browser only.'],
  d_score: ['점수', 'Score'],
  d_total: ['합계 {n}점', 'Total {n}'],
  d_strong: ['주요 흔적 {n}가지', '{n} major signs'],
  d_rules: ['단계가 정해지는 기준', 'How the level is decided'],
  d_rule1: ['합계가 25점 이상이면 주의입니다.', 'A total of 25 or more is a caution.'],
  d_rule2: ['합계가 60점 이상이고 주요 흔적이 한 가지 이상이면 경고입니다.', 'A total of 60 or more with at least one major sign is a warning.'],
  d_rule3: ['합계가 100점 이상이고 주요 흔적이 두 가지 이상이면 위험입니다.', 'A total of 100 or more with at least two major signs is danger.'],
  d_rule_more: ['주요 흔적은 위 다섯 가지 가운데 25점 이상인 것입니다. 나머지 네 가지는 거드는 점수입니다.', 'Major signs are those of the first five rows with 25 points or more. The other four only add weight.'],
  d_held: ['기록을 보낸 때의 점수입니다. 단계는 한 번 오르면 10분 동안, 위험은 그 PC 나 프로그램을 다시 켤 때까지 내려가지 않습니다.', 'Score when the record was sent. A level holds for 10 minutes; danger holds until that PC or the program restarts.'],
  d_family: ['흔적', 'Sign'],
  d_time: ['시간 순서', 'Timeline'],
  d_time_none: ['남은 기록이 없습니다.', 'Nothing recorded.'],
  d_level_to: ['{l} 단계가 되었습니다', 'Level changed to {l}'],
  d_paths: ['망가진 파일', 'Damaged files'],
  d_paths_note: ['%U% 는 사용자 이름을 가린 자리입니다.', '%U% stands for the user name.'],
  d_paths_none: ['파일 이름이 기록되지 않았습니다.', 'No file names recorded.'],
  d_more: ['외 {n}개', '{n} more'],
  d_susp: ['의심 프로그램(추정)', 'Suspected programs (estimate)'],
  d_susp_none: ['가려낸 프로그램이 없습니다.', 'None identified.'],
  d_susp_at: ['{loc}에 있음', 'In {loc}'],
  d_susp_age: ['실행한 지 {n}초', 'Started {n}s before'],
  d_susp_wr: ['1초에 {n}KB 를 씀', 'Writing {n} KB/s'],
  d_susp_pid: ['프로세스 번호 {n}', 'Process {n}'],
  d_cmds: ['실행된 명령', 'Commands run'],
  d_cmds_none: ['기록된 명령이 없습니다.', 'No commands recorded.'],
  d_ana: ['분석', 'Analysis'],
  d_ana_none: ['아직 분석하지 않았습니다.', 'Not analysed yet.'],
  d_ana_go: ['분석하기', 'Analyse'],
  d_ana_re: ['다시 분석하기', 'Analyse again'],
  d_ana_busy: ['분석하는 중입니다. 1분쯤 걸릴 수 있습니다.', 'Analysing. This can take a minute.'],
  d_src_template: ['만든 방법: 정해진 틀', 'Made by: fixed template'],
  d_src_model: ['만든 방법: 이 PC 안의 분석 모델', 'Made by: analysis model on this PC'],
  d_ana_note: ['분석은 참고용입니다. 단계는 PC 가 잰 점수로만 정해집니다.', 'For reference only. The level comes from the score measured on the PC.'],
  d_conf: ['확신 정도 {n} / 100', 'Confidence {n} / 100'],
  d_evidence: ['근거', 'Evidence'],
  v_ransom: ['랜섬웨어일 가능성이 큽니다', 'Likely ransomware'],
  v_benign: ['정상 작업일 가능성이 큽니다', 'Likely normal work'],
  v_unclear: ['아직 가리기 어렵습니다', 'Not clear yet'],
  d_hyp: ['정상 작업이라면: {x}', 'If normal work: {x}'],
  d_act: ['처리', 'Handling'],
  d_note: ['메모', 'Note'],
  d_note_ph: ['누가 무엇을 했는지 적어 두세요', 'Write who did what'],
  d_ack: ['확인함으로 표시', 'Mark as seen'],
  d_close: ['사건 닫기', 'Close incident'],
  d_acked: ['확인함으로 표시했습니다.', 'Marked as seen.'],
  d_closed: ['사건을 닫았습니다.', 'Incident closed.'],
  d_close_note: ['사건을 닫아도 그 PC 의 단계는 내려가지 않습니다. 경고와 주의는 조용해지면 10분 뒤 내려가고, 위험은 그 PC 를 다시 켜야 사라집니다.', 'Closing does not lower the level on the PC. Lower levels drop 10 minutes after it goes quiet; danger clears when that PC restarts.'],
  d_sign: ['처리한 사람', 'Handled by'],
  d_sign_at: ['처리한 시각', 'Handled at'],
  by_hand: ['확인 {n}', 'Seen {n}'],

  qr_title: ['QR 사진 읽기', 'Read a QR photo'],
  qr_lead: ['경고 화면의 QR 을 찍은 사진을 올리면 그 PC 이름과 사건 번호를 읽습니다.', 'Upload a photo of the QR on a warning screen to read the PC name and incident number.'],
  qr_pick: ['사진 고르기', 'Choose a photo'],
  qr_drop: ['또는 사진을 여기에 끌어다 놓으세요. PNG, JPG, BMP, 12MB 까지', 'Or drop a photo here. PNG, JPG or BMP up to 12 MB'],
  qr_busy: ['사진에서 QR 을 찾는 중입니다.', 'Looking for the QR.'],
  qr_none: ['사진에서 QR 을 찾지 못했습니다. QR 이 화면에 크게 나오게, 흔들리지 않게 다시 찍어 주세요.', 'No QR found. Take the photo again with the QR large and steady.'],
  qr_type: ['PNG, JPG, BMP 사진만 읽을 수 있습니다.', 'Only PNG, JPG and BMP photos can be read.'],
  qr_big: ['사진이 12MB 보다 큽니다. 크기를 줄여서 올려 주세요.', 'The photo is larger than 12 MB. Make it smaller first.'],
  qr_ok: ['확인값이 맞습니다. 글이 바르게 읽혔습니다.', 'The check value is right. The text was read correctly.'],
  qr_badcrc: ['확인값이 맞지 않습니다. 이 내용을 그대로 믿지 말고 경고 화면과 대조하거나 다시 찍어 주세요.', 'The check value is wrong. Do not rely on this; compare it with the warning screen or take the photo again.'],
  qr_foreign: ['기척의 QR 이 아닙니다. 들어 있는 글은 아래와 같습니다.', 'This is not a Gicheok QR. It contains the text below.'],
  qr_raw: ['QR 에 든 글', 'Text in the QR'],
  qr_level: ['단계', 'Level'],
  qr_time: ['시각', 'Time'],
  qr_host: ['PC 이름', 'PC name'],
  qr_files: ['망가진 문서(추정)', 'Damaged documents (estimate)'],
  qr_id: ['사건 번호', 'Incident number'],
  qr_fam: ['찾은 흔적', 'Signs found'],
  qr_contact: ['담당자', 'Contact'],
  qr_phone: ['휴대폰에서 바로 읽으려면 조치 안내를 쓰세요.', 'To read it on a phone, use the guide.'],

  b_title: ['꾸러미 검사', 'Check a bundle'],
  b_lead: ['USB 나 CD 로 옮길 꾸러미(zip)가 만든 그대로인지 확인합니다. 감염된 PC 에 꽂았던 USB 도 여기서 다시 검사하세요.', 'Check that a USB or CD bundle (zip) is exactly as it was made. Check it again here after it has been in an infected PC.'],
  b_pick: ['zip 파일 고르기', 'Choose a zip file'],
  b_drop: ['또는 zip 파일을 여기에 끌어다 놓으세요. 64MB 까지', 'Or drop a zip file here. Up to 64 MB'],
  b_big: ['파일이 64MB 보다 큽니다. 꾸러미가 맞는지 확인해 주세요.', 'The file is larger than 64 MB. Check that it is a bundle.'],
  b_busy: ['꾸러미를 검사하는 중입니다.', 'Checking the bundle.'],
  b_ok: ['써도 되는 꾸러미입니다', 'This bundle is fine to use'],
  b_ok_more: ['서명과 파일이 모두 맞습니다.', 'The signature and every file match.'],
  b_dev: ['개발용 열쇠로 서명한 시험판입니다. 업무용 PC 에는 쓰지 마세요.', 'Signed with the development key. Do not use it on work PCs.'],
  b_pre: ['아직 현장 검증 전인 시험판입니다. 일하는 PC 에 넣기 전에 다른 PC 에서 먼저 써 보세요.', 'This is a test version, not yet proven in the field. Try it on a spare PC before a working one.'],
  b_bad: ['이 꾸러미를 쓰지 마세요', 'Do not use this bundle'],
  b_bad_more: ['만든 뒤에 달라진 곳이 {n}군데 있습니다. 새 꾸러미를 다시 만들어 검사해 주세요.', '{n} things differ from the original. Make a new bundle and check it again.'],
  b_bad_0: ['검사를 통과하지 못했습니다. 새 꾸러미를 다시 만들어 검사해 주세요.', 'It did not pass. Make a new bundle and check it again.'],
  b_ver: ['판 번호', 'Version'],
  b_key: ['서명 열쇠', 'Signing key'],
  b_key_rel: ['배포용', 'Release'],
  b_key_dev: ['개발용', 'Development'],
  b_path: ['파일', 'File'],
  b_kind: ['달라진 점', 'Problem'],
  b_list: ['달라진 곳', 'Problems found'],
  k_missing: ['있어야 할 파일이 없습니다', 'A listed file is missing'],
  k_extra: ['목록에 없는 파일이 들어 있습니다', 'A file that is not on the list'],
  k_hash: ['내용이 바뀌었습니다', 'The contents changed'],
  k_size: ['크기가 다릅니다', 'The size is different'],
  k_signature: ['서명이 맞지 않습니다', 'The signature is wrong'],
  k_key: ['모르는 열쇠로 서명했습니다', 'Signed with an unknown key'],
  k_traversal: ['폴더 밖을 가리키는 이름입니다', 'The name points outside the folder'],
  k_duplicate: ['같은 이름이 두 번 들어 있습니다', 'The same name appears twice'],
  k_rollback: ['전에 쓰던 것보다 오래된 판입니다', 'Older than the version in use'],
  k_autorun: ['꽂으면 저절로 실행되는 파일입니다', 'A file that runs by itself when plugged in'],
  k_hidden: ['숨겨진 파일입니다', 'A hidden file'],
  k_shortcut: ['바로 가기 파일입니다', 'A shortcut file'],
  k_other: ['알 수 없는 문제입니다', 'Unknown problem'],

  h_title: ['설정·도움말', 'Setup and help'],
  h_add: ['PC 추가하는 법', 'How to add a PC'],
  h_add1: ['콘솔 PC 의 방화벽에서 UDP 47821 을 사내망에만 엽니다.', 'On the console PC, allow UDP 47821 from the local network only.'],
  h_add2: ['아래 설정 조각을 추가할 PC 의 rg.ini 에 넣습니다.', 'Put the settings below into rg.ini for the PC you are adding.'],
  h_add3: ['그 PC 에서 관리자 권한으로 rgagent.exe --install --ini rg.ini 를 실행합니다.', 'On that PC, run rgagent.exe --install --ini rg.ini as administrator.'],
  h_add4: ['1분 안에 PC 현황에 나타납니다. 안 보이면 두 PC 가 같은 사내망인지, 열쇠가 같은지 확인합니다.', 'It appears under PCs within a minute. If not, check that both PCs are on the same network and use the same key.'],
  h_add5: ['자세한 사건 기록까지 받으려면 콘솔을 --open-lan 으로 켜고, rg.ini 의 console 에 콘솔 PC 의 IP 주소와 포트를 적습니다.', 'To receive full incident records, start the console with --open-lan and set console in rg.ini to the console PC’s IP address and port.'],
  h_key: ['rg.ini 에 넣을 설정', 'Settings for rg.ini'],
  h_key_warn: ['이 열쇠를 가진 사람은 가짜 소식을 보낼 수 있습니다. 화면을 찍거나 메신저로 보내지 마세요.', 'Anyone with this key can send false messages. Do not photograph it or send it by messenger.'],
  h_show: ['보이기', 'Show'],
  h_hide: ['숨기기', 'Hide'],
  h_copy: ['복사', 'Copy'],
  h_copied: ['복사했습니다.', 'Copied.'],
  h_nocopy: ['복사하지 못했습니다. 글을 선택해 직접 복사해 주세요.', 'Could not copy. Select the text and copy it yourself.'],
  h_states: ['상태 표시', 'State marks'],
  h_s_danger: ['랜섬웨어로 보입니다. 그 PC 를 바로 멈추게 하세요.', 'Looks like ransomware. Have that PC stopped now.'],
  h_s_warning: ['랜섬웨어일 수 있습니다. 바로 그 PC 로 가세요.', 'May be ransomware. Go to that PC now.'],
  h_s_caution: ['평소와 다른 변경입니다. 사용자에게 무슨 작업인지 물어보세요.', 'Unusual changes. Ask the user what they are doing.'],
  h_s_silent: ['3분 넘게 소식이 없습니다. 꺼졌거나, 랜선이 빠졌거나, 프로그램이 멈춘 것입니다.', 'Nothing heard for over 3 minutes. The PC is off, unplugged, or the program stopped.'],
  h_s_stopped: ['프로그램이 정상으로 끝났다고 알렸습니다.', 'The program said it ended normally.'],
  h_s_ok: ['3분 안에 소식이 왔고 이상이 없습니다.', 'Heard within 3 minutes, nothing unusual.'],
  h_limit: ['이 콘솔이 하지 않는 일', 'What this console does not do'],
  h_limit1: ['PC 를 대신 멈추거나 파일을 되살리지 않습니다. 알림을 본 사람이 움직여야 합니다.', 'It does not stop a PC or restore files. Someone has to act on the alert.'],
  h_limit2: ['정상 작업에 잘못 울리거나, 랜섬웨어를 놓칠 수 있습니다. 백업을 따로 두세요.', 'It can raise a false alert or miss ransomware. Keep separate backups.'],
  h_phone: ['휴대폰 안내', 'Phone guide'],
  h_phone_more: ['경고 화면을 찍으면 할 일을 보여 주는 한 장짜리 안내입니다. 인터넷 없이 열립니다.', 'A one-page guide that reads the warning screen and lists what to do. Works without internet.'],
  h_about: ['콘솔 판 번호 {v}', 'Console version {v}'],
} as const satisfies Record<string, Pair>;

export type Key = keyof typeof T;

export function t(key: Key, vars: Record<string, string | number> = {}): string {
  return p(T[key]).replace(/\{(\w+)\}/g, (all, k: string) => (k in vars ? String(vars[k]) : all));
}

const two = (n: number): string => String(n).padStart(2, '0');

export function clock(ms: number): string {
  const d = new Date(ms);
  return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
}

export function when(ms: number): string {
  if (!(ms > 0)) return t('unknown');
  const d = new Date(ms), year = d.getFullYear() === new Date().getFullYear() ? '' : lang === 'ko' ? `${d.getFullYear()}년 ` : `${d.getFullYear()} `;
  const hm = `${two(d.getHours())}:${two(d.getMinutes())}`;
  if (lang === 'ko') return `${year}${d.getMonth() + 1}월 ${d.getDate()}일 ${hm}`;
  return `${year}${d.toLocaleString('en-US', { month: 'short' })} ${d.getDate()}, ${hm}`;
}

/** step = 초를 몇 초 단위로 끊을지 */
export function ago(ms: number, now: number, step = 1): string {
  if (!(ms > 0)) return t('ago_none');
  const s = Math.max(0, Math.floor((now - ms) / 1000));
  if (s < Math.max(5, step)) return t('ago_now');
  if (s < 60) return t('ago_s', { n: s - (s % step) });
  if (s < 3600) return t('ago_m', { n: Math.floor(s / 60) });
  if (s < 86400) return t('ago_h', { n: Math.floor(s / 3600) });
  return t('ago_d', { n: Math.floor(s / 86400) });
}

export const num = (n: number): string => n.toLocaleString('en-US');
