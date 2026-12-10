// 경고 화면을 휴대폰으로 찍은 듯한 시험 사진 여섯 장을 만든다(기울임, 흐림, 어두움, 원근, 작게, 잡음)
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url)), lib = join(here, '../../../third_party/qrcodegen');

export function crc16(s) {
  let c = 0xffff;
  for (const b of Buffer.from(s)) { c ^= b << 8; for (let i = 0; i < 8; i++) c = (c & 0x8000 ? (c << 1) ^ 0x1021 : c << 1) & 0xffff; }
  return c;
}
/** RGQ1 글(C5) */
export function rgq1({ level = 3, time = '2026-12-10 09:41', host = '회계-PC3', fam = '124', files = 37, id = '7C3A91E2', crc, actions = ['1 지금 멈추기 누르기(안 되면 전원 10초)', '2 랜선/외장하드/USB 뽑기', '3 다시 켜지 말고 담당자에게 전화'], contact = '김담당 061-000-0000' } = {}) {
  const head = `RG1 L${level} ${time} ${host}\nF:${fam} N:${files} ID:${id}`;
  return `${head} C:${crc ?? crc16(head).toString(16).toUpperCase().padStart(4, '0')}\n${actions.join('\n')}\n${contact}\n`;
}

export function qrMaker() {
  const dir = mkdtempSync(join(tmpdir(), 'rgqr-')), bin = join(dir, 'qrgen');
  execFileSync('cc', ['-O1', '-I', lib, '-o', bin, join(here, 'qrgen.c'), join(lib, 'qrcodegen.c')]);
  return {
    rows: (text) => execFileSync(bin, { input: text }).toString().trim().split('\n'),
    done: () => rmSync(dir, { recursive: true, force: true }),
  };
}

const svg = (rows) => {
  const n = rows.length + 8;
  return `<svg class="qr" viewBox="0 0 ${n} ${n}" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h${n}v${n}H0z"/><path d="${rows.flatMap((r, y) => [...r].map((c, x) => (c === '1' ? `M${x + 4} ${y + 4}h1v1h-1z` : ''))).join('')}"/></svg>`;
};
const screen = (rows) => `<div class="pc"><div class="bar">랜섬웨어로 보입니다</div><div class="body"><div><p>문서 37개가 망가진 것으로 보이고 계속 늘 수 있습니다.</p><b>지금 이 순서대로 하세요</b><p>1 [지금 멈추기]를 누르세요. 안 되면 전원 단추를 10초 동안 누르세요.</p><p>2 랜선, 외장 하드, USB 를 뽑으세요.</p><p>3 다시 켜지 말고 전화하세요: 김담당 061-000-0000</p><span class="stop">지금 멈추기</span></div>${svg(rows)}</div></div>`;
const CSS = `*{box-sizing:border-box}body{margin:0;width:800px;height:1060px;overflow:hidden;background:#7d7566;font:22px/1.4 "Noto Sans CJK KR",sans-serif;display:flex;align-items:center;justify-content:center;perspective:1100px}
.pc{flex:none;width:1024px;background:#fff;border:26px solid #2b2d2c;color:#000}.bar{background:#c4161c;color:#fff;font-size:46px;font-weight:800;padding:14px 26px}.body{display:flex;gap:24px;padding:22px 26px}.body p{margin:0 0 12px}.qr{flex:none;width:300px;height:300px}.stop{display:inline-block;margin-top:8px;padding:12px 30px;background:#c4161c;color:#fff;font-weight:800}
canvas{position:fixed;inset:0;width:100%;height:100%;image-rendering:pixelated}`;

/* dpr 4 면 3200×4240, 요즘 휴대폰 사진 크기 */
export const SHOTS = [
  { name: 'tilted', css: '.pc{transform:translateX(-190px) rotate(17deg) scale(.92)}', dpr: 4, noise: 0.08 },
  { name: 'blurred', css: '.pc{transform:translateX(-230px) rotate(-4deg) scale(1.05);filter:blur(1.8px)}', dpr: 3, noise: 0.08 },
  { name: 'dim', css: '.pc{transform:translateX(-200px) rotate(3deg)}body{filter:brightness(.28) contrast(.75)}', dpr: 3, noise: 0.15 },
  { name: 'perspective', css: '.pc{transform:translateX(-170px) rotateY(34deg) rotateX(14deg) rotate(-5deg)}', dpr: 3, noise: 0.1 },
  { name: 'small', css: '.pc{transform:rotate(-6deg) scale(.42)}', dpr: 4, noise: 0.08 },
  { name: 'noisy', css: '.pc{transform:translateX(-200px) rotate(7deg) scale(.95);filter:blur(.6px)}', dpr: 2, noise: 0.5 },
];

export async function shoot(browser, rows, shot) {
  const ctx = await browser.newContext({ viewport: { width: 800, height: 1060 }, deviceScaleFactor: shot.dpr }), page = await ctx.newPage();
  await page.setContent(`<style>${CSS}${shot.css}</style>${screen(rows)}<canvas></canvas>`);
  /* 씨앗이 정해진 잡음 */
  await page.evaluate((amount) => {
    const c = document.querySelector('canvas'), g = c.getContext('2d');
    c.width = innerWidth * devicePixelRatio / 2; c.height = innerHeight * devicePixelRatio / 2;
    const d = g.createImageData(c.width, c.height);
    let s = 12345;
    for (let i = 0; i < d.data.length; i += 4) {
      s = (Math.imul(s, 1103515245) + 12345) >>> 0;
      d.data[i] = d.data[i + 1] = d.data[i + 2] = (s >>> 16) & 255;
      d.data[i + 3] = 255 * amount;
    }
    g.putImageData(d, 0, 0);
  }, shot.noise);
  const jpg = await page.screenshot({ type: 'jpeg', quality: 72 });
  await ctx.close();
  return jpg;
}
