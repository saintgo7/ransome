/* 콘솔 화면의 뼈대: 머리, 로그인, 화면 바꾸기(주소의 # 뒤), 위험 알림 */
import { api, ApiError, whenLoggedOut } from './api';
import { loading, notice, type View } from './common';
import { h, setText, swap } from './dom';
import { logo, stateIcon } from './icons';
import { clock, currentLang, recall, remember, setLang, t } from './i18n';
import { live } from './live';
import { ring, setMuted, soundState, unlock } from './sound';
import { board } from './views/board';
import { bundle } from './views/bundle';
import { help } from './views/help';
import { incident } from './views/incident';
import { incidents } from './views/incidents';
import { qr } from './views/qr';

const root = document.getElementById('app')!;
const SIGNED = 'rg.signed';
let demo = false, version = '', view: View | null = null, signedOut = false;
let say: (() => void) | null = null; // 머리의 연결·소리 표시 고치기

/* ---- 위험 알림: 새로 위험이 된 PC 가 있으면 멈출 때까지 소리와 제목으로 알린다 ---- */
const ringing = new Map<string, string>(); // PC 번호 → 이름
let known: Set<string> | null = null; // 이미 알고 있는 위험
function watch(): void {
  if (!live.loaded) return;
  const now = new Map<string, string>();
  for (const a of live.agents.values()) if (a.state === 'danger') now.set(a.id, a.host);
  /* 자세한 기록만 오고 사내망 신호는 막힌 PC */
  for (const i of live.incidents.values()) if (i.level === 3 && i.state === 'open' && !now.has(i.agentId)) now.set(i.agentId, i.host);
  if (known) for (const [id, host] of now) if (!known.has(id)) ringing.set(id, host);
  for (const id of ringing.keys()) if (!now.has(id)) ringing.delete(id);
  known = new Set(now.keys());
  alarm();
}
function alarm(): void {
  ring(ringing.size > 0);
  say?.();
  title();
}
function quiet(): void {
  ringing.clear();
  alarm();
}
function title(): void {
  const n = signedOut ? 0 : known?.size ?? 0, first = [...ringing.values()][0];
  const base = `${view?.title ? `${view.title} - ` : ''}${t('app')}`;
  const want = first ? `[${t('st_danger')}] ${first} - ${t('app')}` : n ? `[${t('title_danger', { n })}] ${base}` : base;
  if (document.title !== want) document.title = want;
}
live.onNow(watch);

/* ---- 뼈대 ---- */
function demoBand(): HTMLElement | null {
  return demo ? h('p', { class: 'demo' }, h('b', {}, t('demo_band')), ' ', t('demo_more')) : null;
}
function langButton(redraw: () => void): HTMLElement {
  const other = currentLang() === 'ko' ? 'en' : 'ko';
  return h('button', { type: 'button', class: 'lang', lang: other, onclick: () => { setLang(other); redraw(); } }, other === 'en' ? 'English' : '한국어');
}

function frame(): void {
  document.documentElement.lang = currentLang();
  const links = ([['', 'nav_board'], ['incidents', 'nav_incidents'], ['qr', 'nav_qr'], ['bundle', 'nav_bundle'], ['help', 'nav_help']] as const).map(([path, key]) => h('a', { href: `#/${path}`, 'data-path': path }, t(key), path === 'incidents' ? h('b', { class: 'open' }) : null));
  const open = links[1]!.querySelector('b')!;
  const conn = h('span', { class: 'conn', role: 'status' }), sound = h('button', { type: 'button', class: 'sound' });
  const lost = h('div', { class: 'lost noprint', hidden: true }), lostText = h('p'), bell = h('div', { class: 'bell noprint', role: 'alert', hidden: true }), bellText = h('b');
  const main = h('main', { id: 'main', tabindex: -1 });
  lost.append(lostText, h('button', { type: 'button', class: 'btn quiet', onclick: () => void live.start() }, t('retry')));
  bell.append(stateIcon('danger', 30), bellText, h('button', { type: 'button', class: 'btn', onclick: quiet }, t('sound_stop')));
  sound.addEventListener('click', () => {
    if (soundState() !== 'locked') setMuted(soundState() === 'on');
    void unlock().then(() => say?.());
  });
  say = () => {
    const c = live.conn, s = soundState();
    conn.className = `conn c-${c}`;
    setText(conn, t(c === 'ok' ? 'conn_ok' : c === 'lost' ? 'conn_lost' : 'conn_wait'));
    conn.title = live.synced ? clock(live.synced) : '';
    lost.hidden = c !== 'lost';
    setText(lostText, live.loaded ? `${t('lost_long', { t: clock(live.synced) })} ${t('lost_do')}` : `${live.error || t('lost_never')} ${t('lost_do')}`);
    sound.className = `sound s-${s}`;
    setText(sound, t(s === 'locked' ? 'sound_hint' : s === 'on' ? 'sound_on' : 'sound_off'));
    sound.title = s === 'locked' ? t('sound_why') : '';
    sound.setAttribute('aria-pressed', String(s === 'on'));
    const names = [...ringing.values()];
    bell.hidden = names.length === 0;
    if (names[0]) setText(bellText, names.length > 1 ? t('ring_more', { h: names[0], n: names.length - 1 }) : t('ring', { h: names[0] }));
    let n = 0;
    for (const i of live.incidents.values()) if (i.state === 'open') n++;
    open.hidden = n === 0;
    setText(open, n > 99 && live.moreIncidents ? '99+' : String(n));
    open.title = t('open_count', { n });
  };
  swap(root,
    h('a', { class: 'skip', href: '#main', onclick: (e: Event) => { e.preventDefault(); main.focus(); } }, t('to_main')), demoBand(),
    h('header', { class: 'top noprint' }, h('div', { class: 'wrap' }, h('a', { class: 'brand', href: '#/' }, logo(28), t('app')), h('nav', { 'aria-label': t('nav') }, links), h('div', { class: 'tools' }, conn, sound, langButton(() => { frame(); go(); })))),
    bell, lost, main);
  say();

  go = () => {
    const [name = '', id = ''] = location.hash.replace(/^#\/?/, '').split('/');
    view?.done?.();
    view = null;
    for (const a of links) if (a.dataset['path'] === name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    main.className = `at-${name || 'board'}`;
    const needsList = name !== 'qr' && name !== 'bundle' && name !== 'help';
    if (needsList && !live.loaded) swap(main, h('div', { class: 'wrap page' }, loading()));
    else {
      view = name === 'incidents' ? (id ? incident(decode(id)) : incidents()) : name === 'qr' ? qr() : name === 'bundle' ? bundle() : name === 'help' ? help(version) : board();
      swap(main, view.el);
    }
    title();
  };
}
const decode = (s: string): string => { try { return decodeURIComponent(s); } catch { return s; } };
let go: () => void = () => {};

live.on(() => {
  if (signedOut) return;
  if (!view && live.loaded) go(); else view?.update?.();
  say?.();
});
setInterval(() => { if (!document.hidden) view?.tick?.(); }, 1000);
window.addEventListener('hashchange', () => { if (signedOut) return; go(); window.scrollTo(0, 0); });
for (const e of ['pointerdown', 'keydown']) window.addEventListener(e, () => { if (soundState() === 'locked') void unlock().then(() => say?.()); }, { capture: true });

/* ---- 로그인 ---- */
function login(message = ''): void {
  signedOut = true;
  view?.done?.();
  view = null;
  say = null;
  known = null;
  ringing.clear();
  ring(false);
  live.reset();
  document.documentElement.lang = currentLang();
  const pass = h('input', { type: 'password', id: 'pass', autocomplete: 'current-password', required: true }), out = h('div', {}, message ? notice('info', message) : null), button = h('button', { type: 'submit', class: 'btn' }, t('login_go'));
  const form = h('form', { class: 'panel', onsubmit: (e: Event) => { e.preventDefault(); void send(); } }, h('p', { class: 'brand' }, logo(28), t('app')), h('h1', {}, t('login_title')), h('label', { for: 'pass' }, t('login_pass')), pass, button, out, h('p', { class: 'soft' }, t('login_hint')));
  async function send(): Promise<void> {
    button.disabled = true;
    try {
      await api.login(pass.value);
      signedOut = false;
      remember(SIGNED, '1');
      begin();
    } catch (e) {
      const code = e instanceof ApiError ? e.status : 0;
      swap(out, notice('bad', code === 401 ? t('login_bad') : code === 429 ? t('login_many') : e instanceof Error ? e.message : String(e)));
      pass.select();
    }
    button.disabled = false;
  }
  swap(root, demoBand(), h('main', { class: 'door' }, form, h('div', { class: 'door-foot' }, h('p', {}, t('login_guide')), h('p', {}, h('a', { class: 'btn quiet', href: 'guide' }, t('guide_open'))), langButton(() => login()))));
  title();
  pass.focus();
}
whenLoggedOut(() => { remember(SIGNED, ''); if (!signedOut) login(); });

function begin(): void {
  frame();
  go();
  void live.start();
}

/* 로그인한 적이 없으면 목록부터 묻지 않는다(시연 서버는 로그인 없이 열린다) */
async function boot(): Promise<void> {
  if (!recall(SIGNED)) {
    swap(root, h('div', { class: 'wrap' }, loading()));
    try {
      const o = await api.health();
      version = o.version;
      demo = o.demo;
      if (!demo) return login();
      begin();
      return;
    } catch { /* 아래로: 끊김 표시를 하고 계속 다시 연결한다 */ }
  }
  begin();
  void about();
}

/* 시연 표시와 판 번호는 나중에 와도 된다 */
async function about(): Promise<void> {
  try {
    const o = await api.health();
    version = o.version;
    if (o.demo && !demo) { demo = true; if (signedOut) login(); else { frame(); go(); } }
  } catch { setTimeout(() => void about(), 5000); }
}
void boot();
