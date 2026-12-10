/* 사건 목록 */
import { ApiError, serverNow, type Incident } from '../api';
import { badge, failed, famWords, incState, type View } from '../common';
import { h, Rows, setText, swap, type Row } from '../dom';
import { ago, num, t, when } from '../i18n';
import { live, newest } from '../live';

type Pick = '' | Incident['state'];

function row(): Row<Incident> {
  const lamp = h('span', { class: 'lamp' }), host = h('span', { class: 'host' }), what = h('span', { class: 'what' }), state = h('span', { class: 'state' }), time = h('time'), seen = h('span', { class: 'seen' });
  const link = h('a', {}, lamp, h('span', { class: 'mid' }, host, what), state, h('span', { class: 'times' }, time, seen));
  let now: Incident, level = -1;
  const tick = (): void => setText(seen, ago(now.updated || now.opened, serverNow(), 10));
  return {
    el: h('li', {}, link), tick,
    set(i) {
      now = i;
      if (level !== i.level) swap(lamp, badge((level = i.level)));
      link.className = `inc i-${i.state}`;
      link.setAttribute('href', `#/incidents/${encodeURIComponent(i.id)}`);
      setText(host, i.host);
      setText(what, [i.files ? t('files_est', { n: num(i.files) }) : '', i.summary || famWords(i.fam)].filter(Boolean).join('. '));
      setText(state, incState(i));
      setText(time, when(i.opened));
      tick();
    },
  };
}

export function incidents(): View {
  let pick: Pick = '';
  const tabs = ([['', 'inc_all'], ['open', 'inc_open'], ['acked', 'inc_acked'], ['closed', 'inc_closed']] as const).map(([s, k]) => h('button', { type: 'button', class: 'tab', 'data-pick': s, onclick: () => { pick = s; update(); } }, t(k), ' ', h('b')));
  const list = h('ul', { class: 'incs' }), rows = new Rows<Incident>(list, (i) => i.id, row);
  const none = h('div', { class: 'empty' }), foot = h('p', { class: 'more' }), loaded = h('span'), error = h('div');
  const more = h('button', { type: 'button', class: 'btn quiet', onclick: () => void older() }, t('inc_more'));
  foot.append(more, ' ', loaded);
  async function older(): Promise<void> {
    more.disabled = true;
    swap(error);
    try { await live.older(); } catch (e) { swap(error, failed(e instanceof ApiError ? e.message : String(e), () => void older())); }
    more.disabled = false;
  }
  function update(): void {
    const all = [...live.incidents.values()].sort(newest), n = { '': all.length, open: 0, acked: 0, closed: 0 };
    for (const i of all) n[i.state]++;
    for (const b of tabs) {
      const s = b.dataset['pick'] as Pick;
      b.setAttribute('aria-pressed', String(s === pick));
      setText(b.querySelector('b')!, num(n[s]));
    }
    const shown = pick ? all.filter((i) => i.state === pick) : all;
    rows.show(shown);
    none.hidden = shown.length > 0;
    if (!none.hidden) swap(none, all.length ? h('p', {}, t('inc_none_f')) : [h('h2', {}, t('inc_none')), h('p', {}, t('inc_none_more'))]);
    more.hidden = !live.moreIncidents;
    setText(loaded, all.length ? t('inc_loaded', { n: num(all.length) }) : '');
  }
  update();
  return {
    el: h('div', { class: 'wrap page' }, h('div', { class: 'page-head' }, h('h1', {}, t('inc_title')), h('div', { class: 'tabs', role: 'group', 'aria-label': t('inc_title') }, tabs)), list, none, error, foot),
    title: t('inc_title'), update, tick: () => rows.tick(),
  };
}
