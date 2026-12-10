/* 설정·도움말 */
import { api } from '../api';
import { notice, stateName, type View } from '../common';
import { h, swap } from '../dom';
import { stateIcon } from '../icons';
import { t, type Key } from '../i18n';

const STATES = ['danger', 'warning', 'caution', 'silent', 'stopped', 'ok'] as const;

export function help(version: string): View {
  const box = h('div', { class: 'key' });
  function hide(): void {
    swap(box, h('button', { type: 'button', class: 'btn', onclick: () => void show() }, t('h_show')));
  }
  async function show(): Promise<void> {
    try {
      const text = await api.key(), pre = h('pre', {}, text), said = h('span', { role: 'status' });
      const copy = async (): Promise<void> => {
        try { await navigator.clipboard.writeText(text); said.textContent = t('h_copied'); } catch { getSelection()?.selectAllChildren(pre); said.textContent = t('h_nocopy'); }
      };
      swap(box, pre, h('p', { class: 'btns' }, h('button', { type: 'button', class: 'btn', onclick: () => void copy() }, t('h_copy')), h('button', { type: 'button', class: 'btn quiet', onclick: hide }, t('h_hide')), said));
    } catch (e) {
      swap(box, notice('bad', e instanceof Error ? e.message : String(e)), h('p', {}, h('button', { type: 'button', class: 'btn', onclick: () => void show() }, t('h_show'))));
    }
  }
  hide();
  const el = h('div', { class: 'wrap page help' }, h('h1', {}, t('h_title')), h('div', { class: 'cols' },
    h('div', { class: 'col' },
      h('section', { class: 'sheet' }, h('h2', {}, t('h_add')), h('ol', { class: 'plain' }, (['h_add1', 'h_add2', 'h_add3', 'h_add4', 'h_add5'] as const).map((k) => h('li', {}, t(k))))),
      h('section', { class: 'sheet' }, h('h2', {}, t('h_key')), h('p', {}, t('h_key_warn')), box)),
    h('div', { class: 'col' },
      h('section', { class: 'sheet' }, h('h2', {}, t('h_states')), h('ul', { class: 'legend' }, STATES.map((s) => h('li', {}, stateIcon(s, 26), h('div', {}, h('b', {}, stateName(s)), h('p', {}, t(`h_s_${s}` as Key))))))),
      h('section', { class: 'sheet' }, h('h2', {}, t('h_limit')), h('p', {}, t('h_limit1')), h('p', {}, t('h_limit2'))),
      h('section', { class: 'sheet' }, h('h2', {}, t('h_phone')), h('p', {}, t('h_phone_more')), h('p', {}, h('a', { class: 'btn quiet', href: 'guide', target: '_blank', rel: 'noopener' }, t('guide_open')))),
      version ? h('p', { class: 'soft' }, t('h_about', { v: version })) : null)));
  return { el, title: t('h_title'), done: () => swap(box) };
}
