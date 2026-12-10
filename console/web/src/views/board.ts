/* PC 현황. 위 흰 벽 = 지금 볼 PC, 진한 띠 아래 = 나머지 PC 의 명패 */
import { serverNow, type Agent, type State } from '../api';
import { famWords, gone, levelName, levelState, stateName, type View } from '../common';
import { h, Rows, setText, swap, type Row } from '../dom';
import { stateIcon } from '../icons';
import { ago, num, t } from '../i18n';
import { live, newest } from '../live';
import { openPc } from './pc';

const FIRST = 300;
const STATES: readonly State[] = ['danger', 'warning', 'caution', 'silent', 'stopped', 'ok'];
const REST: Record<State, number> = { danger: 0, warning: 0, caution: 0, silent: 1, stopped: 2, ok: 3 };

/** 작을수록 먼저. 4 미만이면 위쪽 벽 */
export function rank(a: Agent): number {
  if (gone(a)) return 0;
  return a.state === 'danger' ? 1 : a.state === 'warning' ? 2 : a.state === 'caution' ? 3 : 4 + REST[a.state];
}
const order = (a: Agent, b: Agent): number => rank(a) - rank(b) || b.level - a.level || (rank(a) < 4 ? b.files - a.files : 0) || a.host.localeCompare(b.host, 'ko') || (a.id < b.id ? -1 : 1);

/** 상태 글: 경고 뒤 조용해진 PC 는 따로 말한다 */
export function stateText(a: Agent): string {
  if (!gone(a)) return stateName(a.state);
  return t(a.state === 'silent' ? 'after_silent' : 'after_stopped', { l: levelName(a.level) });
}

/** PC 마다 아직 닫지 않은 가장 새 사건의 번호 */
const latest = new Map<string, string>();

function alertRow(): Row<Agent> {
  const icon = h('span', { class: 'lamp' }), state = h('b'), host = h('span', { class: 'host' }), tags = h('span', { class: 'tags' });
  const why = h('p', { class: 'why' }), files = h('p', { class: 'files' }), seen = h('p', { class: 'seen' }), go = h('a', { class: 'btn' }, t('see_incident'));
  const info = h('button', { type: 'button', class: 'btn quiet', onclick: () => openPc(now.id) }, t('see_pc'));
  const el = h('li', {}, h('div', { class: 'side' }, icon, state), h('div', { class: 'who' }, h('h3', {}, host, ' ', tags), why), h('div', { class: 'nums' }, files, seen), h('div', { class: 'go' }, go, info));
  let now: Agent, drawn = '';
  const tick = (): void => setText(seen, t('last_seen', { t: ago(now.lastSeen, serverNow()) }));
  return {
    el, tick,
    set(a) {
      now = a;
      const look = `${a.state}${a.level}${a.test}${a.os}`;
      if (look !== drawn) {
        drawn = look;
        el.className = `alert lv${a.level}${gone(a) ? ' gone' : ''}`;
        swap(icon, stateIcon(gone(a) ? levelState(a.level) : a.state, 30));
        swap(tags, a.os ? `Windows ${a.os}` : '', a.test ? h('span', { class: 'tag' }, t('test_flag')) : null);
      }
      setText(state, stateText(a));
      setText(host, a.host);
      const signs = famWords(a.fam) || t('no_signs');
      setText(why, gone(a) ? `${t(a.state === 'silent' ? 'go_see' : 'go_see_stop')} ${signs}` : signs);
      setText(files, a.files ? t('files_est', { n: num(a.files) }) : t('files_0'));
      const inc = latest.get(a.id);
      go.setAttribute('href', inc ? `#/incidents/${encodeURIComponent(inc)}` : '#/incidents');
      tick();
    },
  };
}

function plate(): Row<Agent> {
  const icon = h('span', { class: 'lamp' }), host = h('span', { class: 'host' }), seen = h('span', { class: 'seen' });
  const button = h('button', { type: 'button', onclick: () => openPc(now.id) }, icon, h('span', { class: 'name' }, host, seen));
  const el = h('li', { class: 'plate' }, button);
  let now: Agent, drawn = '';
  const tick = (): void => setText(seen, `${now.state === 'ok' ? '' : `${stateName(now.state)}, `}${ago(now.lastSeen, serverNow(), 10)}`);
  return {
    el, tick,
    set(a) {
      now = a;
      if (a.state !== drawn) {
        drawn = a.state;
        el.className = `plate s-${a.state}`;
        swap(icon, stateIcon(a.state, 22));
      }
      setText(host, a.host);
      button.title = `${a.host}, ${stateName(a.state)}`;
      tick();
    },
  };
}

export function board(): View {
  let filter: State | '' = '', word = '', most = FIRST;
  const counts = new Map<State, HTMLElement>();
  const filters = STATES.map((s) => {
    const n = h('b');
    counts.set(s, n);
    return h('button', { type: 'button', class: 'count', 'data-state': s, 'aria-pressed': 'false', onclick: () => { filter = filter === s ? '' : s; most = FIRST; update(); } }, stateIcon(s, 22), h('span', {}, stateName(s)), n);
  });
  const head = h('h1'), calm = h('p', { class: 'calm' }, t('board_need0_more'));
  const alerts = h('ul', { class: 'alerts' }), plates = h('ul', { class: 'plates' });
  const rest = h('h2'), none = h('p', { class: 'nofind' }, t('board_nofind'));
  const find = h('input', { type: 'search', id: 'find', autocomplete: 'off', oninput: () => { word = find.value.trim().toLowerCase(); most = FIRST; update(); } });
  const more = h('button', { type: 'button', class: 'btn quiet', onclick: () => { most += FIRST; update(); } });
  const empty = h('div', { class: 'empty' }, h('h1', {}, t('board_none')), h('p', {}, t('board_none_more')), h('p', {}, h('a', { class: 'btn', href: '#/help' }, t('board_how'))));
  const full = h('div', { class: 'boards' },
    h('section', { class: 'wall wrap' }, h('div', { class: 'wall-head' }, head, h('div', { class: 'counts', role: 'group', 'aria-label': t('board_filter') }, filters)), calm, alerts),
    h('section', { class: 'dado' }, h('div', { class: 'wrap' }, h('div', { class: 'dado-head' }, rest, h('p', { class: 'find' }, h('label', { for: 'find' }, t('board_find')), find)), plates, none, h('p', { class: 'more' }, more))));
  const el = h('div', { class: 'view-board' }, empty, full);
  const upper = new Rows<Agent>(alerts, (a) => a.id, alertRow), lower = new Rows<Agent>(plates, (a) => a.id, plate);

  function update(): void {
    const all = [...live.agents.values()].sort(order), n: Record<State, number> = { danger: 0, warning: 0, caution: 0, silent: 0, stopped: 0, ok: 0 };
    for (const a of all) n[a.state]++;
    latest.clear();
    for (const i of [...live.incidents.values()].sort(newest)) if (i.state !== 'closed' && !latest.has(i.agentId)) latest.set(i.agentId, i.id);
    for (const [s, b] of counts) setText(b, num(n[s]));
    for (const b of filters) {
      const s = b.dataset['state'] as State;
      b.setAttribute('aria-pressed', String(filter === s));
      b.classList.toggle('zero', n[s] === 0);
    }
    const shown = all.filter((a) => (!filter || a.state === filter) && (!word || a.host.toLowerCase().includes(word) || a.id.includes(word)));
    const up = shown.filter((a) => rank(a) < 4), down = shown.filter((a) => rank(a) >= 4);
    const need = all.filter((a) => rank(a) < 4).length;
    empty.hidden = all.length > 0;
    full.hidden = all.length === 0;
    setText(head, need ? t('board_need', { n: num(need) }) : t('board_need0'));
    calm.hidden = need > 0;
    setText(rest, t('board_rest', { n: num(all.length - need) }));
    upper.show(up.slice(0, most));
    lower.show(down.slice(0, most));
    none.hidden = shown.length > 0;
    const left = Math.max(0, up.length - most) + Math.max(0, down.length - most);
    more.hidden = left === 0;
    setText(more, t('board_more', { n: num(left) }));
  }
  update();
  return { el, title: t('nav_board'), update, tick() { upper.tick(); lower.tick(); } };
}
