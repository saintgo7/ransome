/* 화면 요소 만들기. 값은 언제나 글자 노드로만 넣는다 */
export type Child = Node | string | number | null | undefined | false;
type Props = Record<string, string | number | boolean | null | undefined | ((e: never) => void)>;

function fill(el: Element, props: Props, kids: readonly (Child | Child[])[]): void {
  for (const [k, v] of Object.entries(props)) {
    if (v === null || v === undefined || v === false) continue;
    if (typeof v === 'function') el.addEventListener(k.slice(2), v as unknown as EventListener);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  add(el, kids.flat());
}

export function add(el: Element, kids: readonly Child[]): void {
  for (const c of kids) {
    if (c === null || c === undefined || c === false) continue;
    el.append(typeof c === 'number' ? String(c) : c);
  }
}

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Props = {}, ...kids: (Child | Child[])[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  fill(el, props, kids);
  return el;
}

const NS = 'http://www.w3.org/2000/svg';
export function svg(tag: string, props: Props = {}, ...kids: SVGElement[]): SVGElement {
  const el = document.createElementNS(NS, tag);
  fill(el, props, kids);
  return el;
}

export function swap(el: Element, ...kids: (Child | Child[])[]): void {
  el.replaceChildren();
  add(el, kids.flat());
}

export function setText(el: Node, s: string): void {
  if (el.textContent !== s) el.textContent = s;
}

export interface Row<T> {
  el: HTMLElement;
  set(item: T): void;
  tick?(): void;
}

/** 열쇠가 같은 줄은 다시 쓰고, 순서가 바뀐 줄만 옮긴다(1,000줄에서도 가볍게) */
export class Rows<T> {
  readonly map = new Map<string, Row<T>>();
  constructor(private readonly box: HTMLElement, private readonly key: (t: T) => string, private readonly make: (t: T) => Row<T>) {}

  show(items: readonly T[]): void {
    const keep = new Set<string>();
    const els: HTMLElement[] = [];
    for (const it of items) {
      const k = this.key(it);
      if (keep.has(k)) continue;
      keep.add(k);
      let row = this.map.get(k);
      if (!row) this.map.set(k, (row = this.make(it)));
      row.set(it);
      els.push(row.el);
    }
    for (const [k, row] of this.map) {
      if (keep.has(k)) continue;
      row.el.remove();
      this.map.delete(k);
    }
    let at = this.box.firstElementChild;
    for (const el of els) {
      if (el === at) at = at.nextElementSibling;
      else this.box.insertBefore(el, at);
    }
  }

  tick(): void {
    for (const row of this.map.values()) row.tick?.();
  }
}
