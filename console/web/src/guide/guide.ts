/* 휴대폰 안내: 사진 → 이 휴대폰 안에서 해독 → 확인값 대조 → 할 일. 값은 글자 노드로만 넣는다 */
import { FAMS, LEVELS, pick, type Lang, type Pair } from '../core/words';
import { parseRgq1, phoneIn, type Rgq1 } from '../core/rgq1';
import { findQr, open } from './decode';

const W = {
  busy: ['사진에서 QR 을 찾는 중입니다.', 'Looking for the QR in the photo.'],
  none: ['사진에서 QR 을 읽지 못했습니다. 더 가까이, 흔들리지 않게 다시 찍거나 사건 번호를 적어 주세요.', 'Could not read a QR. Take it again, closer and steady, or type the incident number.'],
  broken: ['이 파일은 사진으로 열 수 없습니다. 다른 사진을 골라 주세요.', 'This file cannot be opened as a photo. Choose another one.'],
  foreign: ['랜섬 경보기의 QR 이 아닙니다. 경고 화면의 QR 을 찍어 주세요.', 'This is not a Ransom Alarm QR. Photograph the QR on the warning screen.'],
  badcrc: ['확인값이 맞지 않습니다', 'The check value is wrong'],
  badcrc2: ['글이 바뀌었거나 잘못 읽혔습니다. 아래 내용은 경고 화면과 대조하세요. 할 일은 그대로 따르면 됩니다.', 'The text was changed or misread. Compare it with the warning screen. The steps below still apply.'],
  okcrc: ['확인값이 맞습니다', 'Check value is right'],
  id: ['사건 번호', 'Incident number'],
  id_tell: ['담당자에게 전화해 이 번호를 불러 주세요.', 'Call the person in charge and read out this number.'],
  id_bad: ['사건 번호는 숫자와 A~F 로 된 8자리입니다.', 'The incident number has 8 characters: digits and A to F.'],
  time: ['경고가 뜬 시각', 'Time of the warning'],
  files: ['망가진 것으로 보이는 문서', 'Documents that look damaged'],
  files_n: ['약 {n}개', 'About {n}'],
  signs: ['PC 에서 본 흔적', 'Signs seen on the PC'],
  signs0: ['적힌 흔적이 없습니다', 'None listed'],
  contact: ['담당자', 'Contact'],
  call: ['{n} 로 전화하기', 'Call {n}'],
  next: ['이제 아래 순서대로 하세요.', 'Now follow the steps below.'],
  l0: ['이상 없음', 'Normal'],
  l1: ['평소와 다른 파일 변경이 있습니다', 'Unusual file changes detected'],
  l2: ['랜섬웨어일 수 있습니다', 'This may be ransomware'],
  l3: ['랜섬웨어로 보입니다', 'This looks like ransomware'],
  HANDS: ['이 컴퓨터를 더 만지지 마세요.', 'Do not touch this computer any further.'],
  CALL: ['다시 켜지 말고 전화하세요: {n}', 'Do not turn it back on. Call: {n}'],
  CALL_ONLY: ['전화하세요: {n}', 'Call: {n}'],
  keeper: ['이 컴퓨터를 관리하는 분', 'the person who manages this computer'],
} satisfies Record<string, Pair>;

const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;
const lang = (): Lang => ($<HTMLInputElement>('lang-en').checked ? 'en' : 'ko');
const t = (k: keyof typeof W, n: string | number = ''): string => pick(W[k], lang()).replace('{n}', String(n));

function el(tag: string, cls: string, ...kids: (Node | string)[]): HTMLElement {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  for (const k of kids) e.appendChild(typeof k === 'string' ? document.createTextNode(k) : k);
  return e;
}
const row = (name: string, ...v: (Node | string)[]): HTMLElement => el('div', '', el('dt', '', name), el('dd', '', ...v));

const photo = $('photo'), busy = $('busy'), typed = $<HTMLFormElement>('typed'), result = $('result'), id8 = $<HTMLInputElement>('id8');
const first = [...document.querySelectorAll<HTMLElement>('#steps li')];
/** 언어가 바뀌면 다시 그린다 */
let draw: () => void = () => {};
let run = 0;

function show(...kids: HTMLElement[]): void {
  result.textContent = '';
  for (const k of kids) result.appendChild(k);
  result.hidden = false;
}

/* QR 에 적힌 순서(설비용 PC 는 다르다)대로 할 일 목록을 바꾼다 */
type Step = 'STOP' | 'UNPLUG' | 'CALL' | 'HANDS' | 'CALL_ONLY';
function order(q: Rgq1): Step[] {
  const kind = (s: string): Step | null => (/멈추기|Stop/.test(s) ? 'STOP' : /뽑기|Unplug/.test(s) ? 'UNPLUG' : /만지지|touch/.test(s) ? 'HANDS' : /전화|call/i.test(s) ? 'CALL' : null);
  const got = q.actions.map(kind).filter((s): s is Step => s !== null);
  if (got.length < 3 || new Set(got).size < 3) return ['STOP', 'UNPLUG', 'CALL'];
  return got.includes('STOP') ? got : got.map((s) => (s === 'CALL' ? 'CALL_ONLY' : s));
}
/* 손대지 않기: 화면에 빗금 */
function handsIcon(): Element {
  const NS = 'http://www.w3.org/2000/svg', s = document.createElementNS(NS, 'svg');
  s.setAttribute('viewBox', '0 0 96 96');
  s.setAttribute('aria-hidden', 'true');
  for (const [d, fill, stroke, w] of [['M8 0h80a8 8 0 0 1 8 8v80a8 8 0 0 1-8 8H8a8 8 0 0 1-8-8V8a8 8 0 0 1 8-8z', '#1f5a50', 'none', 0], ['M20 24h56v36H20zM36 76h24M48 60v16', 'none', '#fff', 7], ['M18 78L78 16', 'none', '#ffc61a', 8]] as const) {
    const p = document.createElementNS(NS, 'path');
    for (const [k, v] of [['d', d], ['fill', fill], ['stroke', stroke], ['stroke-width', String(w)], ['stroke-linecap', 'round']] as const) p.setAttribute(k, v);
    s.appendChild(p);
  }
  return s;
}
function setSteps(want: readonly Step[], who = ''): void {
  const ol = document.querySelector('#steps ol')!;
  ol.textContent = '';
  for (const s of want) {
    const ready = first.find((li) => li.dataset['step'] === s);
    if (ready) {
      if (s === 'CALL') ready.querySelectorAll<HTMLElement>('b').forEach((b) => { const l = b.lang as Lang; b.textContent = pick(W.CALL, l).replace('{n}', who || pick(W.keeper, l)); });
      ol.appendChild(ready);
      continue;
    }
    const box = document.createElement('input'), say = el('span', 'say'), call = first.find((li) => li.dataset['step'] === 'CALL')?.querySelector('svg');
    box.type = 'checkbox';
    for (const l of ['ko', 'en'] as const) { const b = el('b', '', pick(W[s === 'CALL_ONLY' ? s : 'HANDS'], l).replace('{n}', who || pick(W.keeper, l))); b.lang = l; say.appendChild(b); }
    ol.appendChild(el('li', '', el('label', '', box, s === 'CALL_ONLY' && call ? call.cloneNode(true) : handsIcon(), say)));
  }
}

function showQr(q: Rgq1): void {
  setSteps(order(q), q.crcOk ? q.contact : '');
  draw = () => {
    const l = lang(), tel = q.crcOk ? phoneIn(q.contact) : null, signs = q.fam.map((n) => FAMS[n - 1]).filter((f) => f !== undefined).map((f) => el('li', '', pick(f.name, l)));
    const level = el('p', `level lv${q.level}`, `${pick(LEVELS[q.level]!, l)}. ${t((['l0', 'l1', 'l2', 'l3'] as const)[q.level]!)}`);
    const inside = el('div', 'in', el('p', 'host', q.host || '-'),
      el('dl', '', row(t('id'), el('span', 'big-id', q.id)), row(t('time'), q.time), row(t('files'), t('files_n', q.files.toLocaleString('en-US'))), row(t('signs'), signs.length ? el('ul', '', ...signs) : t('signs0')), ...(q.contact ? [row(t('contact'), q.contact)] : [])));
    if (tel) {
      const a = el('a', 'btn call', t('call', tel.text)) as HTMLAnchorElement;
      a.href = `tel:${tel.tel}`;
      inside.appendChild(a);
    }
    inside.appendChild(el('p', q.crcOk ? 'ok' : '', q.crcOk ? `${t('okcrc')}. ${t('next')}` : t('next')));
    const bad = el('p', 'badcrc', el('b', '', t('badcrc')), t('badcrc2'));
    bad.setAttribute('role', 'alert');
    show(...(q.crcOk ? [level, inside] : [bad, level, inside]));
  };
  draw();
  typed.hidden = true;
  result.focus();
  result.scrollIntoView();
}

function showId(id: string): void {
  setSteps(['STOP', 'UNPLUG', 'CALL']);
  draw = () => show(el('div', 'in', el('p', '', t('id')), el('p', 'big-id', id), el('p', '', t('id_tell')), el('p', '', t('next'))));
  draw();
  result.focus();
  result.scrollIntoView();
}

function ask(why: 'none' | 'broken' | 'foreign'): void {
  result.hidden = true;
  draw = () => { $('why').textContent = t(why); };
  typed.hidden = false;
  draw();
}

async function read(file: File): Promise<void> {
  const mine = ++run, bar = $<HTMLProgressElement>('busy-bar');
  typed.hidden = true;
  result.hidden = true;
  busy.hidden = false;
  setSteps(['STOP', 'UNPLUG', 'CALL']);
  draw = () => { $('busy-text').textContent = t('busy'); };
  draw();
  bar.value = 0;
  let text: string | null = null, opened = true;
  try {
    const img = await open(file);
    text = await findQr(img, (s) => parseRgq1(s)?.crcOk === true, (part) => { if (mine === run) bar.value = part; });
  } catch { opened = false; }
  if (mine !== run) return;
  busy.hidden = true;
  const q = text === null ? null : parseRgq1(text);
  if (q) showQr(q); else ask(!opened ? 'broken' : text === null ? 'none' : 'foreign');
}

for (const id of ['take', 'choose']) {
  const input = $<HTMLInputElement>(id);
  input.addEventListener('change', () => {
    const f = input.files?.[0];
    if (f) void read(f);
    input.value = '';
  });
}
typed.addEventListener('submit', (e) => {
  e.preventDefault();
  const id = id8.value.replace(/[^0-9a-z]/gi, '').toUpperCase(), ok = /^[0-9A-F]{8}$/.test(id);
  $('id-bad').textContent = ok ? '' : t('id_bad');
  if (ok) showId(id); else id8.focus();
});
for (const id of ['lang-ko', 'lang-en']) $(id).addEventListener('change', () => { document.documentElement.lang = lang(); draw(); });
document.documentElement.lang = lang();
photo.hidden = false;
