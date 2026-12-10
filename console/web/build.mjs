// 화면 파일을 만든다: node build.mjs [출력 폴더]. 같은 입력이면 같은 바이트가 나온다
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const here = dirname(fileURLToPath(import.meta.url));
const out = resolve(process.argv[2] ?? join(here, 'dist'));
const src = (name) => join(here, 'src', name);
const common = { absWorkingDir: here, bundle: true, minify: true, charset: 'utf8', legalComments: 'none', write: false, logLevel: 'warning' };

async function bundle(entry, target) {
  const r = await build({ ...common, entryPoints: [entry], format: 'iife', target });
  return r.outputFiles[0].text.trim();
}

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
writeFileSync(join(out, 'app.js'), (await bundle('src/app.ts', 'es2020')) + '\n');
writeFileSync(join(out, 'app.css'), (await bundle('src/app.css', 'es2020')) + '\n');
copyFileSync(src('index.html'), join(out, 'index.html'));
copyFileSync(src('icon.svg'), join(out, 'icon.svg'));

// 휴대폰 안내는 한 파일: 코드와 모양을 안에 넣고, 해시로만 허용하는 정책도 함께 넣는다
const js = await bundle('src/guide/guide.ts', 'es2017');
const css = await bundle('src/guide/guide.css', 'es2017');
if (/<\/(script|style)|<!--/i.test(js + css)) throw new Error('한 파일에 넣을 수 없는 글자가 코드에 있음');
const hash = (s) => `'sha256-${createHash('sha256').update(s).digest('base64')}'`;
const parts = {
  '%CSP%': `default-src 'none'; img-src blob: data:; style-src ${hash(css)}; script-src ${hash(js)}; base-uri 'none'; form-action 'none'`,
  '%CSS%': css,
  '%JS%': js,
};
const page = readFileSync(src('guide/guide.html'), 'utf8').replace(/%(CSP|CSS|JS)%/g, (k) => parts[k]);
writeFileSync(join(out, 'guide.html'), page);
