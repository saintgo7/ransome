/* 상태 그림: 색을 못 봐도 모양으로 구별된다 */
import { svg } from './dom';
import type { State } from './api';

const INK = '#16362f';
const bang = (c: string): SVGElement[] => [svg('path', { d: 'M12 6.500v6.500', stroke: c, 'stroke-width': 2.8, 'stroke-linecap': 'round' }), svg('circle', { cx: 12, cy: 17, r: 1.6, fill: c })];

const SHAPES: Record<State, () => SVGElement[]> = {
  danger: () => [svg('path', { d: 'M7.600 1.500h8.800l6.100 6.100v8.800l-6.100 6.100H7.600l-6.100-6.100V7.600z', fill: '#c4161c', stroke: '#fff', 'stroke-width': 1 }), ...bang('#fff')],
  warning: () => [svg('path', { d: 'M12 1l11 11-11 11L1 12z', fill: '#f59a1b', stroke: INK, 'stroke-width': 1.5, 'stroke-linejoin': 'round' }), ...bang('#000')],
  caution: () => [svg('path', { d: 'M12 2l11 19.500H1z', fill: '#ffc61a', stroke: INK, 'stroke-width': 1.5, 'stroke-linejoin': 'round' }), svg('path', { d: 'M12 9v5.500', stroke: '#000', 'stroke-width': 2.6, 'stroke-linecap': 'round' }), svg('circle', { cx: 12, cy: 18, r: 1.5, fill: '#000' })],
  silent: () => [svg('circle', { cx: 12, cy: 12, r: 9.5, fill: '#fff', stroke: INK, 'stroke-width': 2, 'stroke-dasharray': '3.500 2.500' }), svg('path', { d: 'M6 18L18 6', stroke: INK, 'stroke-width': 2.4, 'stroke-linecap': 'round' })],
  stopped: () => [svg('rect', { x: 2.5, y: 2.5, width: 19, height: 19, rx: 2, fill: '#fff', stroke: INK, 'stroke-width': 2 }), svg('path', { d: 'M8.500 8.500h7v7h-7z', fill: INK })],
  ok: () => [svg('circle', { cx: 12, cy: 12, r: 10, fill: '#1f5a50' }), svg('path', { d: 'M7 12.500l3.500 3.500L17 8.800', fill: 'none', stroke: '#fff', 'stroke-width': 2.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' })],
};

export function stateIcon(s: State, size = 24): SVGElement {
  return svg('svg', { viewBox: '0 0 24 24', width: size, height: size, 'aria-hidden': 'true', class: 'ico' }, ...SHAPES[s]());
}

export function logo(size: number): SVGElement {
  return svg('svg', { viewBox: '0 0 64 64', width: size, height: size, 'aria-hidden': 'true' },
    svg('rect', { width: 64, height: 64, rx: 10, fill: '#1f5a50' }), svg('circle', { cx: 32, cy: 32, r: 21, fill: '#c4161c', stroke: '#fff', 'stroke-width': 4 }), svg('circle', { cx: 32, cy: 32, r: 7, fill: '#fff' }));
}
