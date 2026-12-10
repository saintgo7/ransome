/* PC 한 대의 정보 창 */
import { serverNow } from '../api';
import { badge, facts, incState } from '../common';
import { h } from '../dom';
import { stateIcon } from '../icons';
import { ago, num, t, when } from '../i18n';
import { live, newest } from '../live';
import { stateText } from './board';

export function openPc(id: string): void {
  const a = live.agents.get(id);
  if (!a) return;
  const list = [...live.incidents.values()].filter((i) => i.agentId === id).sort(newest).slice(0, 8);
  const box = h('dialog', { class: 'pc', 'aria-labelledby': 'pc-name' },
    h('div', { class: 'pc-head' }, stateIcon(a.state, 30), h('div', {}, h('h2', { id: 'pc-name' }, a.host), h('p', {}, stateText(a)))),
    facts([
      [t('pc_last'), `${ago(a.lastSeen, serverNow())} (${when(a.lastSeen)})`],
      [t('pc_first'), when(a.firstSeen)],
      [t('pc_os'), a.os || t('unknown')],
      [t('pc_ver'), a.ver || t('unknown')],
      [t('pc_run'), (a.portable ? t('portable') : t('pc_installed')) + (a.test ? ` (${t('test_flag')})` : '')],
      [t('pc_total'), t('points', { n: a.total })],
      [t('pc_files'), num(a.files)],
      ...(a.note ? [[t('pc_note'), a.note] as const] : []),
      [t('pc_id'), a.id],
    ]),
    h('h3', {}, t('pc_incidents')),
    list.length ? h('ul', { class: 'pc-inc' }, list.map((i) => h('li', {}, h('a', { href: `#/incidents/${encodeURIComponent(i.id)}`, onclick: () => box.close() }, badge(i.level), h('span', {}, when(i.opened)), h('span', {}, incState(i)))))) : h('p', { class: 'soft' }, t('pc_noinc')),
    h('p', { class: 'pc-foot' }, h('button', { type: 'button', class: 'btn', onclick: () => box.close() }, t('close'))));
  box.addEventListener('click', (e) => { if (e.target === box) box.close(); });
  box.addEventListener('close', () => box.remove());
  document.body.append(box);
  box.showModal();
}
