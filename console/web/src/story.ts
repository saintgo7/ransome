/* 사건 기록(RGI1)의 숫자를 사무실 말로 풀어 쓴다 */
import type { Report } from './api';
import { FAMS, pick, type Pair } from './core/words';
import { currentLang, num, p } from './i18n';

const LOC: readonly Pair[] = [['알 수 없는 곳', 'an unknown place'], ['Windows 폴더', 'the Windows folder'], ['프로그램 폴더', 'Program Files'], ['사용자 폴더', 'the user folder'], ['임시 폴더', 'a temporary folder'], ['USB 같은 이동식 저장 장치', 'a removable drive'], ['네트워크 폴더', 'a network folder']];
export const place = (loc: number): string => p(LOC[loc] ?? LOC[0]!);

/* 특징 번호는 C2. 셀 숫자가 0 이면 null: "0개가 바뀌었습니다" 라고 쓰지 않는다 */
const TELL: readonly ((f: readonly number[]) => Pair | null)[] = [
  (f) => {
    const bad = f[9] ?? 0, day = f[11] ?? 0, mixed = Math.max(f[12] ?? 0, f[39] ?? 0), tail = f[18] ?? 0;
    if (bad) return [`1분 사이에 문서 ${num(bad)}개의 속이 망가졌습니다. 이름은 그대로여도 열리지 않습니다.`, `${num(bad)} documents were damaged within a minute. They no longer open even if the name is unchanged.`];
    if (day) return [`하루 사이에 문서 ${num(day)}개의 속이 조금씩 망가졌습니다.`, `${num(day)} documents were damaged little by little within a day.`];
    if (mixed) return [`문서 ${num(mixed)}개의 내용이 알아볼 수 없게 뒤섞였습니다.`, `The contents of ${num(mixed)} documents were scrambled.`];
    if (!tail) return null;
    return [`문서 ${num(tail)}개의 끝부분이 없어졌습니다.`, `The end of ${num(tail)} documents is missing.`];
  },
  (f) => { const n = (f[23] ?? 0) + (f[24] ?? 0); return n ? [`아무도 쓰지 않는 미끼 파일 ${num(n)}개가 바뀌거나 지워졌습니다.`, `${num(n)} decoy files that nobody uses were changed or deleted.`] : null; },
  (f) => ((f[26] ?? 0) > 1 ? [`돈이나 연락을 요구하는 듯한 글이 폴더 ${num(f[26] ?? 0)}곳에 생겼습니다.`, `Text that seems to demand money or contact appeared in ${num(f[26] ?? 0)} folders.`] : ['돈이나 연락을 요구하는 듯한 글이 생겼습니다.', 'Text that seems to demand money or contact appeared.']),
  (f) => { const n = Math.max(f[19] ?? 0, f[20] ?? 0, f[21] ?? 0, f[22] ?? 0); return n ? [`파일 ${num(n)}개의 이름 끝에 낯선 글자가 붙거나 바뀌었습니다.`, `${num(n)} files got an unfamiliar ending in their names.`] : null; },
  () => ['Windows 의 복구 기능을 지우거나 끄는 명령이 실행되었습니다.', 'A command that removes or turns off Windows recovery was run.'],
  (f) => (f[1] && f[5] ? [`1분 동안 폴더 ${num(f[5] ?? 0)}곳에서 문서 ${num(f[1] ?? 0)}개가 바뀌었습니다.`, `${num(f[1] ?? 0)} documents in ${num(f[5] ?? 0)} folders changed within a minute.`] : null),
  (f) => [`${pick(LOC[f[33] ?? 0] ?? LOC[0]!, 'ko')}에 있는 프로그램이 파일을 많이 쓰고 있었습니다.`, `A program in ${pick(LOC[f[33] ?? 0] ?? LOC[0]!, 'en')} was writing many files.`],
  () => ['PC 안에서 AI 모델을 부르는 움직임이 있었습니다. 이것만으로는 단계가 오르지 않습니다.', 'An AI model was called on the PC. This alone does not raise the level.'],
  () => ['판별 모델도 랜섬웨어의 행위와 비슷하다고 보았습니다. 거드는 점수입니다.', 'The scoring model also found the behaviour similar to ransomware. It only adds weight.'],
];

/** 셀 숫자가 없는 흔적은 이름만 쓴다 */
export function story(r: Report): string[] {
  const en = currentLang() === 'en', blank = r.feat.every((n) => n === 0), out: string[] = [];
  r.fam.forEach((points, i) => {
    const fam = FAMS[i], tell = TELL[i];
    if (points <= 0 || !fam || !tell) return;
    const said = blank ? null : tell(r.feat);
    out.push(said ? said[en ? 1 : 0] : p(fam.name));
  });
  return out;
}

const FIELD: Record<string, Pair> = {
  host: ['PC 이름', 'PC name'], level: ['단계', 'Level'], total: ['합계 점수', 'Total score'], paths: ['망가진 파일', 'Damaged file'], suspects: ['의심 프로그램', 'Suspected program'], cmds: ['실행된 명령', 'Command run'], timeline: ['시간 순서', 'Timeline'],
  mod_doc_60: ['1분 동안 바뀐 문서 수', 'Documents changed in a minute'], dirs_60: ['1분 동안 바뀐 폴더 수', 'Folders changed in a minute'], mm_60: ['1분 동안 망가진 문서 수', 'Documents damaged in a minute'], mm_600: ['10분 동안 망가진 문서 수', 'Documents damaged in 10 minutes'], mm_d24: ['하루 동안 망가진 문서 수', 'Documents damaged in a day'],
  canary_hit_600: ['바뀐 미끼 파일 수', 'Decoy files changed'], canary_del_600: ['지워진 미끼 파일 수', 'Decoy files deleted'], note_max_60: ['협박 글과 닮은 정도', 'Similarity to a ransom note'], note_dirs_600: ['협박 글이 생긴 폴더 수', 'Folders with the note'], inhibit_600: ['복구를 막는 명령 수', 'Commands against recovery'],
  dblext_60: ['이름이 덧붙은 파일 수', 'Files with an added ending'], cdpair_60: ['복사 뒤 지워진 원본 수', 'Originals deleted after copying'], susp_wr_kbps: ['의심 프로그램이 쓰는 양', 'Write speed of the suspect'], llm_ind_600: ['AI 모델을 부른 횟수', 'AI model calls'],
};

/** 근거의 필드 이름("feat.mm_60", "fam.F2", "paths[3]")을 읽을 수 있는 말로 */
export function fieldName(field: string): string {
  const fam = /^fam\.?\[?F?(\d)\]?$/.exec(field);
  if (fam) { const f = FAMS[Number(fam[1]) - 1]; if (f) return p(f.name); }
  const m = /^(?:feat\.)?(\w+?)(?:\[(\d+)\])?(?:\.\w+)?$/.exec(field), name = m && FIELD[m[1] ?? ''];
  return name ? p(name) + (m[2] ? ` ${Number(m[2]) + 1}` : '') : field;
}

const HYP: Record<string, Pair> = { archive: ['압축', 'Compressing files'], backup: ['백업', 'A backup'], transcode: ['영상·사진 변환', 'Converting media'], cleanup: ['파일 정리', 'Tidying files'], install: ['프로그램 설치', 'Installing software'], drm: ['문서 보안 프로그램', 'Document security software'], sync: ['파일 동기화', 'File sync'], other: ['그 밖의 작업', 'Other work'] };
export const hypothesis = (h: string): string => { const x = HYP[h]; return x ? p(x) : ''; };
