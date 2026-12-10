/* 경고 화면 QR 사진 읽기 */
import { api, ApiError, type QrResult } from '../api';
import { badge, dropBox, facts, famWords, loading, notice, type View } from '../common';
import { h, swap } from '../dom';
import { num, t } from '../i18n';

const MAX = 12 * 1024 * 1024;

function result(r: QrResult): HTMLElement {
  const q = r.parsed, raw = h('section', { class: 'raw' }, h('h2', {}, t('qr_raw')), h('pre', {}, r.text));
  if (!q) return h('div', {}, notice('bad', t('qr_foreign')), raw);
  return h('div', {},
    q.crcOk ? notice('info', t('qr_ok')) : notice('stop', t('qr_badcrc')),
    facts([[t('qr_level'), badge(q.level)], [t('qr_host'), q.host], [t('qr_time'), q.time], [t('qr_id'), h('code', { class: 'id' }, q.id)], [t('qr_files'), num(q.files)], [t('qr_fam'), famWords(q.fam) || t('no_signs')], ...(q.contact ? [[t('qr_contact'), q.contact] as const] : [])]), raw);
}

export function qr(): View {
  const out = h('div', { class: 'out' }), shot = h('img', { alt: '', class: 'shot', hidden: true });
  let url = '', run = 0;
  const drop = (): void => { if (url) URL.revokeObjectURL(url); url = ''; };
  async function use(f: File): Promise<void> {
    const mine = ++run;
    drop();
    shot.hidden = true;
    if (f.type && !/^image\/(png|jpe?g|bmp|x-ms-bmp)$/.test(f.type)) return swap(out, notice('bad', t('qr_type')));
    if (f.size > MAX) return swap(out, notice('bad', t('qr_big')));
    shot.src = url = URL.createObjectURL(f);
    shot.hidden = false;
    swap(out, loading(t('qr_busy')));
    try {
      const r = await api.qr(f);
      if (mine === run) swap(out, result(r));
    } catch (e) {
      if (mine === run) swap(out, notice('bad', e instanceof ApiError && e.status === 422 ? t('qr_none') : e instanceof Error ? e.message : String(e)));
    }
  }
  shot.onerror = () => { shot.hidden = true; };
  const el = h('div', { class: 'wrap page tool' }, h('h1', {}, t('qr_title')), h('p', { class: 'lead' }, t('qr_lead')),
    dropBox(t('qr_pick'), t('qr_drop'), 'image/png,image/jpeg,image/bmp', (f) => void use(f)), h('div', { class: 'tool-out' }, shot, out),
    h('p', { class: 'soft' }, `${t('qr_phone')} `, h('a', { href: 'guide', target: '_blank', rel: 'noopener' }, t('guide_open'))));
  return { el, title: t('qr_title'), done: drop };
}
