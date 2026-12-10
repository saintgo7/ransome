/* 여러 화면이 같이 쓰는 조각 */
import { h, svg, type Child } from './dom';
import { stateIcon } from './icons';
import { p, t, type Key } from './i18n';
import { FAMS, LEVELS } from './core/words';
import type { Agent, Incident, State } from './api';

/** 화면 하나. 떠날 때 done 을 부른다 */
export interface View {
  el: HTMLElement;
  title: string;
  update?(): void;
  tick?(): void;
  done?(): void;
}

export const LEVEL_STATE: readonly State[] = ['ok', 'caution', 'warning', 'danger'];
export const levelState = (n: number): State => LEVEL_STATE[n] ?? 'ok';
export const levelName = (n: number): string => p(LEVELS[n] ?? LEVELS[0]!);
export const stateName = (s: State): string => t(`st_${s}` as Key);

/** 경고 이상이던 PC 가 조용해지거나 끝남 */
export const gone = (a: Agent): boolean => (a.state === 'silent' || a.state === 'stopped') && a.level >= 2;

export function famWords(fam: readonly number[]): string {
  return fam.map((n) => FAMS[n - 1]).filter((f) => f !== undefined).map((f) => p(f.name)).join(', ');
}

/** 단계 표시판: 모양 + 글자 + 색 */
export function badge(level: number, extra = ''): HTMLElement {
  return h('span', { class: `badge lv${level} ${extra}` }, stateIcon(levelState(level), 20), h('span', {}, levelName(level)));
}

export const incState = (i: Incident): string => t(`inc_${i.state}`);

export function notice(kind: 'info' | 'bad' | 'stop', ...kids: Child[]): HTMLElement {
  return h('div', { class: `notice ${kind}`, role: kind === 'info' ? 'status' : 'alert' }, ...kids);
}

export function failed(message: string, again: () => void): HTMLElement {
  return notice('bad', h('p', {}, message), h('button', { type: 'button', class: 'btn quiet', onclick: again }, t('again')));
}

/** 5초가 지나면 늦다고 알린다 */
export function loading(text = t('loading')): HTMLElement {
  const el = h('p', { class: 'loading', role: 'status' }, text);
  setTimeout(() => { if (el.isConnected) el.textContent = `${text} ${t('slow')}`; }, 5000);
  return el;
}

/** 합계 눈금: 0~140점, 25·60·100 에 금 */
export function scale(total: number): SVGElement {
  const x = (n: number): number => (Math.min(n, 140) / 140) * 560;
  const mark = (n: number): SVGElement[] => {
    const label = svg('text', { x: x(n) + 5, y: 33, 'font-size': 14, fill: '#16362f' });
    label.append(String(n));
    return [svg('path', { d: `M${x(n)} 0v36`, stroke: '#16362f', 'stroke-width': 2 }), label];
  };
  return svg('svg', { viewBox: '0 0 560 38', class: 'scale', 'aria-hidden': 'true' },
    svg('rect', { width: 560, height: 16, fill: '#cfe3da' }), svg('rect', { width: x(total), height: 16, fill: '#16362f' }), ...mark(25), ...mark(60), ...mark(100));
}

export function bar(value: number, cap: number): SVGElement {
  return svg('svg', { viewBox: '0 0 100 8', preserveAspectRatio: 'none', class: 'bar', 'aria-hidden': 'true' },
    svg('rect', { width: 100, height: 8, fill: '#cfe3da' }), svg('rect', { width: (Math.min(value, cap) / cap) * 100, height: 8, fill: '#16362f' }));
}

/** 파일 고르기 + 끌어다 놓기 */
export function dropBox(label: string, hint: string, accept: string, use: (f: File) => void): HTMLElement {
  const input = h('input', { type: 'file', accept, class: 'sr', onchange: () => { const f = input.files?.[0]; input.value = ''; if (f) use(f); } });
  const box = h('div', { class: 'drop' }, h('label', { class: 'btn pick' }, input, label), h('p', {}, hint));
  const over = (on: boolean) => (e: DragEvent): void => { e.preventDefault(); box.classList.toggle('over', on); };
  box.addEventListener('dragover', over(true));
  box.addEventListener('dragleave', over(false));
  box.addEventListener('drop', (e) => { over(false)(e); const f = e.dataTransfer?.files[0]; if (f) use(f); });
  return box;
}

export function facts(items: readonly (readonly [string, Child])[]): HTMLElement {
  return h('dl', { class: 'facts' }, items.map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v))));
}
