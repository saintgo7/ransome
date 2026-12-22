/* USB·CD 꾸러미 검사 */
import { api, type BundleResult } from '../api';
import { dropBox, facts, loading, notice, type View } from '../common';
import { h, swap } from '../dom';
import { num, t, type Key } from '../i18n';

const MAX = 64 * 1024 * 1024;
const PRERELEASE = true; /* 현장 검증 전: 출시용 열쇠로 서명했어도 시험판이라고 알린다(contracts/pubkey.h 의 RG_PRERELEASE 와 함께 바꾼다) */
const KINDS = ['missing', 'extra', 'hash', 'size', 'signature', 'key', 'traversal', 'duplicate', 'rollback', 'autorun', 'hidden', 'shortcut'];
const kind = (k: string): string => (KINDS.includes(k) ? t(`k_${k}` as Key) : `${t('k_other')} (${k})`);

function result(name: string, r: BundleResult): HTMLElement {
  const n = r.problems.length;
  return h('div', {},
    r.ok ? h('div', { class: 'verdict good', role: 'status' }, h('h2', {}, t('b_ok')), h('p', {}, t('b_ok_more')))
      : h('div', { class: 'verdict stop', role: 'alert' }, h('h2', {}, t('b_bad')), h('p', {}, n ? t('b_bad_more', { n: num(n) }) : t('b_bad_0'))),
    r.key === 'DEV' ? notice('bad', t('b_dev')) : r.key === 'REL' && PRERELEASE ? notice('info', t('b_pre')) : null,
    facts([[t('b_path'), name], [t('b_ver'), r.version || t('unknown')], [t('b_key'), r.key === 'REL' ? t('b_key_rel') : r.key === 'DEV' ? t('b_key_dev') : t('unknown')]]),
    n ? h('div', { class: 'scroll', tabindex: 0, role: 'region', 'aria-label': t('b_list') }, h('table', { class: 'problems' }, h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, t('b_kind')), h('th', { scope: 'col' }, t('b_path')))), h('tbody', {}, r.problems.slice(0, 500).map((x) => h('tr', {}, h('td', {}, kind(x.kind)), h('td', {}, h('code', {}, x.path))))))) : null,
    n > 500 ? h('p', { class: 'soft' }, t('d_more', { n: num(n - 500) })) : null);
}

export function bundle(): View {
  const out = h('div', { class: 'out' });
  let run = 0;
  async function use(f: File): Promise<void> {
    const mine = ++run;
    if (f.size > MAX) return swap(out, notice('bad', t('b_big')));
    swap(out, loading(t('b_busy')));
    try {
      const r = await api.bundle(f);
      if (mine === run) swap(out, result(f.name, r));
    } catch (e) {
      if (mine === run) swap(out, notice('bad', e instanceof Error ? e.message : String(e)));
    }
  }
  return { el: h('div', { class: 'wrap page tool' }, h('h1', {}, t('b_title')), h('p', { class: 'lead' }, t('b_lead')), dropBox(t('b_pick'), t('b_drop'), '.zip,application/zip', (f) => void use(f)), out), title: t('b_title') };
}
