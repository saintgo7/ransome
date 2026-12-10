/* 흔적(F1~F9), 단계, 조치의 이름. 콘솔과 휴대폰 안내가 같이 쓴다. [한국어, 영어] */
export type Pair = readonly [ko: string, en: string];
export type Lang = 'ko' | 'en';
export const pick = (p: Pair, lang: Lang): string => p[lang === 'en' ? 1 : 0];

export const LEVELS: readonly Pair[] = [
  ['이상 없음', 'Normal'],
  ['주의', 'Caution'],
  ['경고', 'Warning'],
  ['위험', 'Danger'],
];

/** cap = 가족별 상한(C2b) */
export const FAMS: readonly { name: Pair; cap: number }[] = [
  { name: ['파일 속이 망가짐', 'File contents damaged'], cap: 60 },
  { name: ['미끼 파일이 바뀜', 'Decoy file changed'], cap: 55 },
  { name: ['협박 글이 생김', 'Ransom note appeared'], cap: 50 },
  { name: ['이름이 줄줄이 바뀜', 'Names changed one after another'], cap: 40 },
  { name: ['복구 수단을 지움', 'Recovery options removed'], cap: 40 },
  { name: ['짧은 시간에 넓게 바뀜', 'Many folders changed quickly'], cap: 20 },
  { name: ['낯선 프로그램이 많이 씀', 'Unfamiliar program writing a lot'], cap: 15 },
  { name: ['PC 안에서 AI 를 부름', 'AI model called on the PC'], cap: 5 },
  { name: ['판별 모델', 'Scoring model'], cap: 30 },
];

/** 단계 기준(C2b): 합계와 주요 흔적 수 */
export const THRESHOLDS = [25, 60, 100] as const;
export const STRONG_AT = 25;

/** 조치 번호 1..8(C10) */
export const STEPS: readonly Pair[] = [
  ['그 PC 를 멈춥니다(최대 절전). 안 되면 전원 단추를 10초 동안 누릅니다.', 'Stop that PC (hibernate). If that fails, hold the power button for 10 seconds.'],
  ['랜선과 외장 저장 장치를 뽑습니다.', 'Unplug the network cable and external drives.'],
  ['켜지 말고 그대로 보관합니다.', 'Keep it switched off and store it as it is.'],
  ['공유 폴더를 닫습니다.', 'Close shared folders.'],
  ['다른 PC 의 상태를 확인합니다.', 'Check the other PCs.'],
  ['마지막 백업이 있는지 확인하되, 아직 연결하지 않습니다.', 'Find the latest backup, but do not connect it yet.'],
  ['한국인터넷진흥원 118 에 상담합니다.', 'Call KISA at 118 for advice (Korea).'],
  ['정상 작업이었는지 그 PC 사용자에게 묻습니다.', 'Ask the PC user whether this was normal work.'],
];
