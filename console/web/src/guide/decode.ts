/* 사진에서 QR 찾기: 크기, 자리, 기울기, 밝기를 바꿔 가며 될 때까지 해 본다 */
import jsQR from 'jsqr';

/* ink = 뭉갠 뒤 둘레보다 뚜렷이 어두운 곳만 검게. 잡음이 많은 사진용 */
type Tone = 'raw' | 'stretch' | 'soft' | 'sharp' | 'ink';
type Box = readonly [x: number, y: number, w: number, h: number]; // 사진 안의 비율 자리
interface Try { size: number; tone: Tone; rot?: number; box?: Box }

/* 깨끗한 사진은 첫 번째에 끝난다 */
const WHOLE: readonly Try[] = [{ size: 1400, tone: 'raw' }];
/* QR 이 있을 만한 자리만 잘라서: 작아서 빠르므로 여러 크기와 기울기를 해 본다 */
const NEAR: readonly (readonly [size: number, tone: Tone, rot?: number])[] = [
  [520, 'raw'], [520, 'ink'], [760, 'ink'], [760, 'raw'], [1000, 'sharp'], [400, 'soft'], [640, 'sharp'], [1000, 'ink'],
  [640, 'ink', 25], [640, 'ink', -25], [640, 'sharp', 45], [760, 'raw', 25], [760, 'raw', -25], [880, 'sharp', 15], [880, 'sharp', -15], [880, 'ink', 45],
];
const TILES: readonly Box[] = [0, 0.25, 0.5].flatMap((y) => [0, 0.25, 0.5].map((x) => [x, y, 0.5, 0.5] as const));
const LAST: readonly Try[] = [
  { size: 900, tone: 'raw' }, { size: 1400, tone: 'ink' },
  { size: 2200, tone: 'raw' }, { size: 2200, tone: 'ink' }, { size: 1800, tone: 'sharp' }, { size: 1400, tone: 'raw', rot: 20 }, { size: 1400, tone: 'raw', rot: 45 }, { size: 1400, tone: 'raw', rot: -20 },
  ...TILES.map((box): Try => ({ size: 1000, tone: 'ink', box })), ...TILES.map((box): Try => ({ size: 1200, tone: 'sharp', box })),
];

/* 검고 흰 것이 가장 촘촘히 섞인 자리 두세 곳. 넉넉히, 바짝 */
function near(img: HTMLImageElement): Box[] {
  const d = pixels(img, { size: 900, tone: 'ink' });
  if (!d) return [];
  retouch(d, 'ink');
  const { width: w, height: h, data: px } = d, cell = Math.ceil(Math.max(w, h) / 45), cw = Math.ceil(w / cell), ch = Math.ceil(h / cell), mix = new Float64Array(cw * ch);
  for (let y = 0; y < ch; y++) for (let x = 0; x < cw; x++) {
    let dark = 0, n = 0;
    for (let j = y * cell; j < Math.min(h, (y + 1) * cell); j++) for (let i = x * cell; i < Math.min(w, (x + 1) * cell); i++) { n++; if (px[(j * w + i) * 4] === 0) dark++; }
    const f = dark / Math.max(1, n);
    mix[y * cw + x] = f * (1 - f) * 4;
  }
  /* 정사각 창을 훑어 섞인 정도가 높으면서 큰 곳을 고른다 */
  const found: { score: number; box: Box }[] = [];
  for (let side = 4; side <= Math.min(cw, ch); side++) for (let y = 0; y + side <= ch; y++) for (let x = 0; x + side <= cw; x++) {
    let s = 0;
    for (let j = y; j < y + side; j++) for (let i = x; i < x + side; i++) s += mix[j * cw + i]! - 0.62;
    if (s > 0) found.push({ score: s, box: [x, y, side, side] });
  }
  found.sort((a, b) => b.score - a.score);
  const best: Box[] = [];
  for (const { box: [x, y, side] } of found) {
    if (best.length >= 2) break;
    if (best.some(([bx, by, bs]) => Math.abs(bx - x) < Math.max(bs, side) && Math.abs(by - y) < Math.max(bs, side))) continue;
    best.push([x, y, side, side]);
  }
  const grow = ([x, y, side]: Box, by: number): Box => {
    const pad = side * by, x0 = Math.max(0, x - pad) * cell / w, y0 = Math.max(0, y - pad) * cell / h;
    return [x0, y0, Math.min(1, (x + side + pad) * cell / w) - x0, Math.min(1, (y + side + pad) * cell / h) - y0];
  };
  return best.flatMap((b) => [grow(b, 0.3), grow(b, 0.12)]);
}

function pixels(img: HTMLImageElement, t: Try): ImageData | null {
  const W = img.naturalWidth, H = img.naturalHeight, [bx, by, bw, bh] = t.box ?? [0, 0, 1, 1];
  const sw = W * bw, sh = H * bh, scale = Math.min(t.size / Math.max(sw, sh), 3), w = Math.max(1, Math.round(sw * scale)), h = Math.max(1, Math.round(sh * scale));
  const a = ((t.rot ?? 0) * Math.PI) / 180, cos = Math.abs(Math.cos(a)), sin = Math.abs(Math.sin(a));
  const canvas = document.createElement('canvas');
  canvas.width = Math.ceil(w * cos + h * sin);
  canvas.height = Math.ceil(w * sin + h * cos);
  const c = canvas.getContext('2d', { willReadFrequently: true });
  if (!c) return null;
  c.fillStyle = '#fff';
  c.fillRect(0, 0, canvas.width, canvas.height);
  c.imageSmoothingQuality = 'high';
  c.translate(canvas.width / 2, canvas.height / 2);
  c.rotate(a);
  c.drawImage(img, W * bx, H * by, sw, sh, -w / 2, -h / 2, w, h);
  return c.getImageData(0, 0, canvas.width, canvas.height);
}

function blur(src: Uint8ClampedArray<ArrayBuffer>, w: number, h: number): Uint8ClampedArray<ArrayBuffer> {
  const out = new Uint8ClampedArray(src);
  for (let y = 1; y < h - 1; y++) for (let x = 1; x < w - 1; x++) {
    const i = y * w + x;
    let s = 0;
    for (let d = -w; d <= w; d += w) s += src[i + d - 1]! + src[i + d]! + src[i + d + 1]!;
    out[i] = s / 9;
  }
  return out;
}

function retouch(d: ImageData, tone: Tone): void {
  if (tone === 'raw') return;
  const n = d.width * d.height, px = d.data;
  let g = new Uint8ClampedArray(n);
  for (let i = 0; i < n; i++) g[i] = (px[i * 4]! * 77 + px[i * 4 + 1]! * 150 + px[i * 4 + 2]! * 29) >> 8;
  if (tone !== 'stretch') {
    let soft = blur(g, d.width, d.height);
    if (tone === 'ink') soft = blur(soft, d.width, d.height);
    if (tone === 'sharp') { const wide = blur(blur(soft, d.width, d.height), d.width, d.height); for (let i = 0; i < n; i++) g[i] = soft[i]! + 2 * (soft[i]! - wide[i]!); } else g = soft;
  }
  /* 어두운 쪽 2%, 밝은 쪽 2% 를 버리고 펼친다 */
  const hist = new Uint32Array(256);
  for (let i = 0; i < n; i++) hist[g[i]!]!++;
  let lo = 0, hi = 255;
  for (let s = 0; lo < 255 && (s += hist[lo]!) < n * 0.02; lo++);
  for (let s = 0; hi > 0 && (s += hist[hi]!) < n * 0.02; hi--);
  const k = 255 / Math.max(1, hi - lo);
  for (let i = 0; i < n; i++) px[i * 4] = px[i * 4 + 1] = px[i * 4 + 2] = (g[i]! - lo) * k;
  if (tone === 'ink') ink(px, d.width, d.height);
}

/* 둘레(한 변 = 긴 쪽의 1/12) 평균보다 어두우면 검정 */
function ink(px: Uint8ClampedArray, w: number, h: number): void {
  const sum = new Float64Array((w + 1) * (h + 1)), r = Math.max(8, Math.round(Math.max(w, h) / 24)), W = w + 1;
  for (let y = 0; y < h; y++) for (let x = 0, line = 0; x < w; x++) {
    line += px[(y * w + x) * 4]!;
    sum[(y + 1) * W + x + 1] = sum[y * W + x + 1]! + line;
  }
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const x0 = Math.max(0, x - r), x1 = Math.min(w, x + r), y0 = Math.max(0, y - r), y1 = Math.min(h, y + r), i = (y * w + x) * 4;
    const mean = (sum[y1 * W + x1]! - sum[y0 * W + x1]! - sum[y1 * W + x0]! + sum[y0 * W + x0]!) / ((x1 - x0) * (y1 - y0));
    px[i] = px[i + 1] = px[i + 2] = px[i]! < mean - 40 ? 0 : 255;
  }
}

function textOf(bytes: readonly number[], fallback: string): string {
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(new Uint8Array(bytes)); } catch { return fallback; }
}

export function open(file: Blob): Promise<HTMLImageElement> {
  return new Promise((ok, no) => {
    const url = URL.createObjectURL(file), img = new Image();
    const end = (f: () => void) => (): void => { URL.revokeObjectURL(url); f(); };
    img.onload = end(() => ok(img));
    img.onerror = end(() => no(new Error('image')));
    img.src = url;
  });
}

/** good 이 참인 글을 찾으면 멈춘다. 다른 글은 두 번 똑같이 읽혔을 때만 준다(흐린 사진은 엉뚱한 글이 한 번씩 나온다). 없으면 null */
export async function findQr(img: HTMLImageElement, good: (text: string) => boolean, step: (part: number) => void, limit = 25000): Promise<string | null> {
  const start = Date.now();
  let other: string | null = null;
  const seen = new Set<string>();
  const plan = [...WHOLE];
  for (let i = 0; Date.now() - start < limit; i++) {
    if (i === WHOLE.length) {
      const boxes = near(img);
      plan.push(...NEAR.flatMap(([size, tone, rot = 0]) => boxes.map((box): Try => ({ size, tone, rot, box }))), ...LAST);
    }
    if (i >= plan.length) break;
    step(i / (WHOLE.length + NEAR.length * 4 + LAST.length));
    /* 화면이 멈춘 것처럼 보이지 않게 사이사이 쉰다 */
    await new Promise((r) => setTimeout(r, 0));
    const t = plan[i]!, d = pixels(img, t);
    if (!d) return null;
    retouch(d, t.tone);
    const hit = jsQR(d.data, d.width, d.height, { inversionAttempts: 'dontInvert' });
    if (!hit) continue;
    const text = textOf(hit.binaryData, hit.data);
    if (good(text)) return text;
    if (text && seen.has(text)) other = other ?? text;
    seen.add(text);
  }
  return other;
}
