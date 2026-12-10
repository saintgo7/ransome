// 실제 화면을 모의 서버에 붙여 크로미움에서 확인한다: node dev/check.mjs
// SHOTS=<폴더> 를 주면 캡처를 남긴다
import { createRequire } from 'node:module';
import { mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { agent, LONG, NASTY, PASSWORD, startMock } from './mock.mjs';
import { qrMaker, rgq1, shoot, SHOTS as PHOTOS } from './photos.mjs';

const here = dirname(fileURLToPath(import.meta.url)), dist = join(here, '..', 'dist');
const errs = [], SIZES = [[1280, 800], [390, 844]];
const shots = process.env.SHOTS;
if (shots) mkdirSync(shots, { recursive: true });
const num = {};
const ck = (c, m) => { if (!c) { errs.push(m); console.log(`  실패: ${m}`); } };

function playwright() {
  const req = createRequire(import.meta.url);
  for (const at of [process.env.PLAYWRIGHT, 'playwright', 'playwright-core', join(homedir(), '.local/share/anbubapsang/pw/node_modules/playwright')]) {
    if (!at) continue;
    try { return req(at); } catch { /* 다음 자리 */ }
  }
  console.log('playwright 를 찾지 못함(PLAYWRIGHT 에 경로를 주십시오)');
  process.exit(1);
}
/** 딸려 온 크로미움이 먼저, 없으면 설치된 크롬. 둘 다 없으면 실패한다 */
async function open() {
  const { chromium } = playwright(), why = [];
  for (const executablePath of [process.env.CHROME, undefined, '/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/opt/google/chrome/chrome']) {
    if (executablePath === '') continue;
    try { return await chromium.launch({ executablePath }); } catch (e) { why.push(String(e.message).split('\n')[0]); }
  }
  console.log(`브라우저를 띄우지 못함(CHROME 에 경로를 주십시오)\n${[...new Set(why)].join('\n')}`);
  process.exit(1);
}
const browser = await open();

/** 새 브라우저 창. 콘솔 오류, 예외, 다른 주소로 나간 요청을 모은다 */
async function tab(size, where, opts = {}) {
  const ctx = await browser.newContext({ viewport: { width: size[0], height: size[1] }, locale: 'ko-KR', timezoneId: 'Asia/Seoul', ...opts });
  /* 소리가 실제로 시작되는지 센다 */
  await ctx.addInitScript(() => { window.__tones = 0; const s = AudioBufferSourceNode.prototype.start; AudioBufferSourceNode.prototype.start = function (...a) { window.__tones++; return s.apply(this, a); }; });
  const page = await ctx.newPage(), bad = [];
  const t = { page, ctx, bad, allow: null, hosts: new Set(), name: `${where} ${size[0]}` };
  page.on('console', (m) => { if (m.type() === 'error' && !t.allow?.test(m.text())) bad.push(m.text()); });
  page.on('pageerror', (e) => bad.push(`예외: ${e.message}`));
  page.on('dialog', (d) => { bad.push(`대화 상자: ${d.message()}`); void d.dismiss(); });
  page.on('request', (r) => { const u = new URL(r.url()); if (!['blob:', 'data:'].includes(u.protocol)) t.hosts.add(`${u.protocol}//${u.host}${u.pathname}`); });
  t.done = async (origin) => {
    ck(!bad.length, `${t.name}: 콘솔 오류 ${JSON.stringify(bad.slice(0, 3))}`);
    const out = [...t.hosts].filter((u) => !u.startsWith(origin));
    ck(!out.length, `${t.name}: 다른 주소로 나간 요청 ${out.slice(0, 3)}`);
    await ctx.close();
  };
  return t;
}
async function wide(t, what) {
  const over = await t.page.evaluate(() => Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - document.documentElement.clientWidth);
  ck(over <= 0, `${t.name} ${what}: 가로로 ${over}px 넘침`);
  num.overflow = Math.max(num.overflow ?? 0, over);
}
const shot = async (t, name, fullPage = true) => { if (shots) await t.page.screenshot({ path: join(shots, `${name}-${t.page.viewportSize().width}.png`), fullPage }); };
const see = (t, sel, ms = 5000) => t.page.waitForSelector(sel, { timeout: ms }).then(() => true, () => false);
const text = (t, sel) => t.page.textContent(sel, { timeout: 4000 }).then((s) => s ?? '', () => '');
const go = async (t, m, hash) => { await t.page.goto(`${m.url}#/${hash}`); await t.page.waitForTimeout(150); };

async function login(t, m, hash = '') {
  await t.page.goto(m.url + hash);
  ck(await see(t, '#pass'), `${t.name}: 로그인 화면이 안 뜸`);
  await t.page.fill('#pass', PASSWORD);
  await t.page.click('button[type=submit]');
  ck(await see(t, '.c-ok'), `${t.name}: 로그인 뒤 연결되지 않음`);
}
const noImg = async (t, what) => ck(await t.page.evaluate(() => document.querySelectorAll('img[src="x"], [onerror]').length) === 0, `${t.name} ${what}: 이름이 HTML 로 해석됨`);

/* ---- 콘솔 ---- */
for (const size of SIZES) {
  console.log(`콘솔 ${size[0]}px`);
  /* 로그인, 첫 화면, 모든 화면 */
  let m = await startMock({ dist });
  let t = await tab(size, '기본');
  await t.page.goto(m.url);
  ck(await see(t, '#pass'), '로그인 화면 없음');
  await wide(t, '로그인');
  await shot(t, 'login');
  t.allow = /401/;
  await t.page.fill('#pass', 'wrong');
  await t.page.keyboard.press('Enter');
  ck(await see(t, 'text=암호가 맞지 않습니다'), '틀린 암호 안내 없음');
  t.allow = null;
  await t.page.fill('#pass', PASSWORD);
  await t.page.keyboard.press('Enter');
  ck(await see(t, '.c-ok'), '로그인 뒤 연결되지 않음');
  ck((await text(t, '.alerts li:first-child .side')).includes('소식 끊김'), '경고 뒤 조용해진 PC 가 맨 위가 아님');
  ck(await t.page.locator('.alerts li').count() === 4 && await t.page.locator('.plates li').count() === 8, '현황판의 PC 수가 다름');
  await shot(t, 'board');
  for (const [hash, name] of [['incidents', 'incidents'], ['incidents/6', 'incident'], ['incidents/5', 'incident-noreport'], ['qr', 'qr'], ['bundle', 'bundle'], ['help', 'help'], ['', 'board']]) {
    await go(t, m, hash);
    await wide(t, name);
    if (name !== 'board') await shot(t, name);
  }

  /* 소식이 2초 안에 보이는가, 위험이면 소리와 제목 */
  await go(t, m, '');
  const before = await t.page.evaluate(() => window.__tones), at = Date.now();
  m.agent(agent(1, { host: '회계-PC1', level: 3 }));
  const quick = await t.page.waitForSelector('.alert.lv3:has-text("회계-PC1")', { timeout: 2000 }).then(() => Date.now() - at, () => -1);
  ck(quick >= 0, `${t.name}: 위험 소식이 2초 안에 안 보임`);
  num.sse = Math.max(num.sse ?? 0, quick);
  ck(await see(t, '.bell:not([hidden])') && /위험.*회계-PC1/.test(await t.page.title()), `${t.name}: 위험 알림 띠 또는 제목 (${await t.page.title()})`);
  ck(await t.page.evaluate(() => window.__tones) === before + 1, `${t.name}: 알림 소리가 시작되지 않음`);
  await wide(t, '알림 띠');
  await shot(t, 'board-ringing');
  await t.page.click('.bell button');
  ck(await t.page.isHidden('.bell'), '소리 멈추기 뒤에도 띠가 남음');
  m.agent(agent(1, { host: '회계-PC1', level: 3, files_est: 50 }));
  await t.page.waitForTimeout(200);
  ck(await t.page.isHidden('.bell'), '이미 멈춘 PC 로 다시 울림');
  m.agent(agent(77, { host: NASTY, level: 3, note: NASTY }));
  ck(await see(t, `.alert:has-text("${NASTY}")`, 2000), '이상한 이름이 글자로 안 보임');
  await noImg(t, '현황판');
  ck((await t.page.title()).includes(NASTY), '제목에 이름이 없음');
  await t.page.click('.bell button');
  /* 마지막 소식이 계속 흐른다 */
  const seen = () => t.page.locator('.alert:has-text("현장사무실") .seen, .alert:has-text("도면실-01") .seen').last().textContent();
  const s0 = await seen();
  await t.page.waitForTimeout(2300);
  ck(await seen() !== s0, `마지막 소식 시간이 멈춰 있음(${s0})`);
  m.raw('event: agent\ndata: {깨진 소식\n\n');
  await t.page.click('.alert:has-text("현장사무실") button');
  ck(await see(t, 'dialog[open]'), 'PC 정보 창이 안 열림');
  await wide(t, 'PC 정보');
  await shot(t, 'pc', false);
  await t.page.keyboard.press('Escape');
  await t.page.fill('#find', '도면실');
  await t.page.waitForTimeout(100);
  ck(await t.page.locator('.plates li').count() === 2, 'PC 이름 찾기가 안 됨');

  /* 사건 처리 */
  await go(t, m, 'incidents/6');
  ck(await see(t, '.ana .lead'), '분석이 안 보임');
  ck((await text(t, '.ana')).includes('정해진 틀'), '분석을 만든 방법이 안 보임');
  ck(await t.page.locator('.steps li').count() === 7, '할 일 수가 다름');
  await t.page.check('.steps li:nth-child(1) input');
  await t.page.fill('#note', `${NASTY} 전화함`);
  await t.page.click('text=확인함으로 표시');
  ck(await see(t, '.time li:has-text("전화함")'), '확인 메모가 시간 순서에 없음');
  ck(await t.page.isChecked('.steps li:nth-child(1) input'), '할 일 표시가 사라짐');
  await noImg(t, '사건');
  await t.page.click('.act .btn.quiet');
  ck(await see(t, '.detail-head:has-text("닫음")'), '사건 닫기가 안 됨');
  await go(t, m, 'incidents/4');
  await see(t, '.detail-head:has-text("현장사무실")');
  const sparse = await text(t, '.detail .what');
  ck(sparse.includes('미끼 파일이 바뀜') && !/(^|[^\d,])0(개|곳)/.test(sparse), `셀 숫자가 없는 흔적을 0 으로 적음: ${sparse}`);
  await go(t, m, 'incidents/5');
  await t.page.click('text=분석하기');
  ck(await see(t, '.ana .evid'), '분석하기가 안 됨');

  /* QR, 꾸러미, 열쇠 */
  const png = Buffer.concat([Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64'), Buffer.alloc(300)]);
  const pic = (buffer) => t.page.setInputFiles('input[type=file]', { name: 'a.png', mimeType: 'image/png', buffer });
  await go(t, m, 'qr');
  await pic(png);
  ck(await see(t, 'text=확인값이 맞습니다') && (await text(t, '.facts')).includes('7C3A91E2'), 'QR 결과가 안 보임');
  await wide(t, 'QR 결과');
  await shot(t, 'qr-ok');
  await pic(Buffer.concat([png, Buffer.from('BADCRC')]));
  ck(await see(t, 'text=확인값이 맞지 않습니다'), '틀린 확인값 안내 없음');
  t.allow = /422/;
  await pic(Buffer.from('tiny'));
  ck(await see(t, 'text=QR 을 찾지 못했습니다'), 'QR 없음 안내 없음');
  await t.page.waitForTimeout(100);
  t.allow = null;
  const zip = (s) => t.page.setInputFiles('input[type=file]', { name: 'ransome-usb-3.zip', mimeType: 'application/zip', buffer: Buffer.from(s) });
  await go(t, m, 'bundle');
  await zip('PK good');
  ck(await see(t, '.verdict.good') && (await text(t, '.out')).includes('개발용 열쇠'), '맞는 꾸러미 결과');
  await zip('PK BAD');
  ck(await see(t, '.verdict.stop') && await t.page.locator('.problems tbody tr').count() === 4, '틀린 꾸러미 결과');
  await noImg(t, '꾸러미');
  await wide(t, '꾸러미 결과');
  await shot(t, 'bundle-bad');
  await go(t, m, 'help');
  ck(!m.seen.includes('GET /api/key'), '누르기 전에 열쇠를 받아 옴');
  await t.page.click('text=보이기');
  ck((await text(t, '.key pre')).includes('lan_enable=1'), '설정 조각이 안 보임');
  await wide(t, '열쇠');
  await t.page.click('text=숨기기');
  ck(await t.page.locator('.key pre').count() === 0, '숨긴 열쇠가 남음');

  /* 영어 */
  await t.page.click('.lang');
  for (const hash of ['', 'incidents', 'incidents/6', 'qr', 'bundle', 'help']) {
    await go(t, m, hash);
    await wide(t, `영어 ${hash}`);
    const left = await t.page.evaluate(() => [...document.querySelectorAll('h1, h2, .btn, nav a, dt, label, th, summary')].filter((e) => !e.closest('.alert, .incs, .detail-head .who, .evid') && e.checkVisibility()).map((e) => e.textContent).filter((s) => /[가-힣]/.test(s)));
    ck(!left.length, `영어 화면에 한국어가 남음: ${left.slice(0, 3)}`);
    if (hash === '') await shot(t, 'board-en');
    if (hash === 'incidents/6') await shot(t, 'incident-en');
  }
  await t.page.click('.lang');

  /* 다시 켜면 로그인이 풀린다 → 로그인 화면 */
  await go(t, m, '');
  t.allow = /ERR_|Failed to load|401/;
  await m.stop();
  ck(await see(t, '.c-lost') && await see(t, '.lost:not([hidden])'), '연결 끊김 표시가 없음');
  await wide(t, '끊김');
  await shot(t, 'board-lost');
  ck(await t.page.locator('.alerts li').count() > 0, '끊겼다고 보던 내용이 사라짐');
  m = await startMock({ port: m.port, dist });
  ck(await see(t, '#pass', 20000), '서버를 다시 켠 뒤 로그인 화면이 안 뜸');
  t.allow = null;
  await t.done(`http://127.0.0.1:${m.port}/`);
  await m.stop();

  /* 앞부분 주소 /console/ + 시연: 주 흐름과 다시 연결 */
  m = await startMock({ dist, scene: 'demo', prefix: '/console/' });
  t = await tab(size, '앞부분 주소');
  await t.page.goto(m.url);
  ck(await see(t, '.c-ok') && (await text(t, '.demo')).includes('시연 자료'), '시연 띠 또는 연결');
  await wide(t, '시연');
  await shot(t, 'board-demo');
  await t.page.click('.alert:has-text("회계-PC3") .go a');
  ck(await see(t, '.detail-head:has-text("회계-PC3")'), '앞부분 주소에서 사건이 안 열림');
  await t.page.click('nav a[data-path=help]');
  const [guide] = await Promise.all([t.ctx.waitForEvent('page'), t.page.click('text=조치 안내 열기')]);
  await guide.waitForLoadState();
  ck(guide.url() === `${m.url}guide` && await guide.isVisible('text=이 순서대로 하세요'), `앞부분 주소에서 안내가 안 열림 ${guide.url()}`);
  await guide.close();
  await t.page.click('nav a[data-path=""]');
  t.allow = /ERR_|Failed to load/;
  const port = m.port;
  await m.stop();
  ck(await see(t, '.c-lost'), '시연: 끊김 표시 없음');
  await t.page.waitForTimeout(1500);
  m = await startMock({ port, dist, scene: 'demo', prefix: '/console/' });
  const back = Date.now();
  ck(await see(t, '.c-ok', 20000), '다시 켠 뒤 저절로 연결되지 않음');
  num.reconnect = Math.max(num.reconnect ?? 0, Date.now() - back);
  t.allow = null;
  await t.page.waitForTimeout(300);
  m.agent(agent(88, { host: '다시-연결', level: 2 }));
  ck(await see(t, '.alert:has-text("다시-연결")', 2000), '다시 연결한 뒤 소식이 안 옴');
  ck(m.seen.length > 3 && m.seen.every((s) => / \/console\//.test(s)), `앞부분 밖으로 나간 요청 ${m.seen.filter((s) => !/ \/console\//.test(s)).slice(0, 3)}`);
  await t.done(`http://127.0.0.1:${port}/console/`);
  await m.stop();

  /* 0대 */
  m = await startMock({ dist, scene: 'empty' });
  t = await tab(size, '0대');
  await login(t, m);
  ck(await see(t, 'text=아직 연결된 PC 가 없습니다'), '0대 안내 없음');
  await shot(t, 'board-empty');
  await go(t, m, 'incidents');
  ck(await see(t, 'text=기록된 사건이 없습니다'), '사건 0건 안내 없음');
  await wide(t, '0건');
  m.agent(agent(1));
  await go(t, m, '');
  ck(await see(t, '.plate'), '첫 PC 가 안 나타남');
  await t.done(m.url);
  await m.stop();

  /* PC 1,000대, 사건 1,000건, 긴 이름 */
  m = await startMock({ dist, scene: 'stress' });
  t = await tab(size, '1000대');
  await login(t, m);
  ck((await text(t, '.alerts')).includes(LONG) && (await text(t, '.alerts')).includes(NASTY), '긴 이름 또는 이상한 이름이 안 보임');
  await noImg(t, '1000대');
  await wide(t, '1000대');
  await shot(t, 'board-stress', false);
  const burst = Date.now();
  for (let n = 10; n < 210; n++) m.agent(agent(n, { last_seen: Date.now() }));
  m.agent(agent(500, { host: '폭주뒤', level: 3 }));
  ck(await see(t, '.alert:has-text("폭주뒤")', 2000), '소식 200개 뒤의 위험이 2초 안에 안 보임');
  num.burst = Math.max(num.burst ?? 0, Date.now() - burst);
  await t.page.click('.bell button');
  for (let n = 0; n < 3; n++) if (await t.page.isVisible('.dado .more button')) await t.page.click('.dado .more button');
  await t.page.waitForTimeout(200);
  ck(await t.page.locator('.alerts li, .plates li').count() === 1000, `1000대가 다 안 나옴 ${await t.page.locator('.alerts li, .plates li').count()}`);
  await wide(t, '1000대 모두');
  await go(t, m, 'incidents');
  for (let n = 0; n < 12 && await t.page.isVisible('text=이전 사건 더 보기'); n++) { const c = await t.page.locator('.incs li').count(); await t.page.click('text=이전 사건 더 보기'); await t.page.waitForFunction((k) => document.querySelectorAll('.incs li').length > k || !document.querySelector('.more button')?.checkVisibility(), c, { timeout: 5000 }).catch(() => {}); }
  ck(await t.page.locator('.incs li').count() === 1000, `사건 1000건이 다 안 나옴 ${await t.page.locator('.incs li').count()}`);
  await noImg(t, '사건 목록');
  await wide(t, '사건 1000건');
  await shot(t, 'incidents-stress', false);
  for (const id of [1000, 999, 998]) {
    await go(t, m, `incidents/${id}`);
    ck(await see(t, '.paths li'), `사건 ${id} 가 안 열림`);
    await noImg(t, `사건 ${id}`);
    await wide(t, `사건 ${id}`);
  }
  await go(t, m, 'incidents/1000');
  await shot(t, 'incident-stress');
  const pages = async () => { const pdf = await t.page.pdf({ preferCSSPageSize: true, printBackground: true }); if (shots) writeFileSync(join(shots, 'incident-print-stress.pdf'), pdf); return (pdf.toString('latin1').match(/\/Type\s*\/Page\b(?!s)/g) ?? []).length; };
  num.print = await pages();
  ck(num.print === 1, `가장 긴 사건의 인쇄가 ${num.print}쪽`);
  await t.done(m.url);
  await m.stop();

  /* 느리거나 깨진 서버 */
  m = await startMock({ dist });
  t = await tab(size, '깨진 서버');
  await login(t, m);
  for (const [f, what] of [['broken', /읽을 수 없는 답/], ['html', /읽을 수 없는 답/], ['error', /문제가 생겼습니다/]]) {
    m.fault(f);
    t.allow = /500/;
    await go(t, m, 'incidents/6');
    ck(await see(t, '.notice.bad') && what.test(await text(t, '.notice.bad')), `${f}: 오류 안내 없음`);
    await wide(t, f);
    m.fault('');
    await t.page.click('text=다시 해 보기');
    ck(await see(t, '.what'), `${f}: 다시 해 보기가 안 됨`);
    await go(t, m, '');
  }
  t.allow = null;
  m.fault('slow');
  await go(t, m, 'incidents/4');
  ck(await see(t, 'text=응답이 늦습니다', 7000), '늦는 서버 안내 없음');
  ck(await see(t, '.what', 9000), '늦은 답이 안 보임');
  m.fault('');
  await t.done(m.url);
  m.fault('broken');
  t = await tab(size, '처음부터 깨짐');
  await t.page.goto(m.url);
  ck(await see(t, '.lost:not([hidden])'), '처음부터 깨진 서버: 안내 없음');
  t.allow = /401/;
  m.fault('');
  ck(await see(t, '#pass', 20000), '처음부터 깨진 서버: 나은 뒤 로그인 화면이 안 뜸');
  t.allow = null;
  await t.done(m.url);
  await m.stop();
}

/* 보통 사건의 인쇄도 한 쪽 */
{
  const m = await startMock({ dist, scene: 'demo' }), t = await tab(SIZES[0], '인쇄');
  await go(t, m, 'incidents/6');
  await see(t, '.ana .lead');
  const pdf = await t.page.pdf({ preferCSSPageSize: true, printBackground: true });
  if (shots) writeFileSync(join(shots, 'incident-print.pdf'), pdf);
  ck((pdf.toString('latin1').match(/\/Type\s*\/Page\b(?!s)/g) ?? []).length === 1, '보통 사건의 인쇄가 한 쪽이 아님');
  await t.done(m.url);
  await m.stop();
}

/* ---- 휴대폰 안내 ---- */
console.log('휴대폰 안내');
{
  const m = await startMock({ dist }), qr = qrMaker(), rows = qr.rows(rgq1()), photos = [];
  for (const p of PHOTOS) { const jpg = await shoot(browser, rows, p); photos.push([p.name, jpg]); if (shots) writeFileSync(join(shots, `photo-${p.name}.jpg`), jpg); }
  const plain = (r) => shoot(browser, r, { css: '.pc{transform:translateX(-180px) scale(.9)}', dpr: 2, noise: 0.05 });
  const END = '#result:not([hidden]), #typed:not([hidden])';
  async function feed(t, buffer) {
    await t.page.setInputFiles('#choose', { name: 'p.jpg', mimeType: 'image/jpeg', buffer });
    ck(await see(t, END, 60000), '사진을 넣은 뒤 답이 없음');
  }
  for (const size of SIZES) {
    const t = await tab(size, '안내');
    await t.page.goto(`${m.url}guide`);
    await wide(t, '처음');
    await shot(t, 'guide');
    let hit = 0, slow = 0;
    for (const [name, jpg] of photos) {
      const at = Date.now();
      await feed(t, jpg);
      slow = Math.max(slow, Date.now() - at);
      const ok = await t.page.isVisible('#result') && (await text(t, '#result')).includes('7C3A91E2');
      if (ok) hit++; else console.log(`  못 읽은 사진: ${name}`);
    }
    num[`photos${size[0]}`] = `${hit}/${photos.length}`;
    num.photoMs = Math.max(num.photoMs ?? 0, slow);
    ck(hit >= 5, `${t.name}: 사진 ${hit}/${photos.length} 만 읽음`);
    const r = await text(t, '#result');
    ck(['위험', '회계-PC3', '2026-12-10 09:41', '37개', '파일 속이 망가짐', '미끼 파일이 바뀜', '이름이 줄줄이 바뀜'].every((s) => r.includes(s)), `${t.name}: 읽은 내용이 모자람`);
    ck(await t.page.getAttribute('#result a.call', 'href') === 'tel:0610000000', '전화 단추의 번호');
    ck((await text(t, '#steps li:nth-child(3) b[lang=ko]')).includes('김담당'), '3번 조치에 담당자가 없음');
    ck(await t.page.isVisible('#steps li:nth-child(3)'), '결과 뒤에 할 일이 없음');
    await wide(t, '결과');
    await shot(t, 'guide-result');
    await t.page.click('label.to:visible');
    ck((await text(t, '#result')).includes('This looks like ransomware') && await t.page.isVisible('text=Do not: pay money'), '안내의 영어 전환');
    await wide(t, '영어');
    await shot(t, 'guide-result-en');
    await t.page.click('label.to:visible');
    await feed(t, await plain(qr.rows(rgq1({ crc: '0000' }))));
    ck((await text(t, '#result')).includes('확인값이 맞지 않습니다') && await t.page.locator('#result a.call').count() === 0, '틀린 확인값: 안내가 없거나 전화 단추가 남음');
    await wide(t, '틀린 확인값');
    await shot(t, 'guide-badcrc');
    await feed(t, await plain(qr.rows(rgq1({ level: 2, host: NASTY, fam: '0', contact: '전산실', actions: ['1 랜선/외장하드/USB 뽑기', '2 담당자에게 전화', '3 이 컴퓨터를 만지지 않기'] }))));
    ck((await text(t, '#result .host')) === NASTY && await t.page.locator('#result a.call').count() === 0, '이상한 이름 또는 번호 없는 담당자');
    ck(/뽑으세요/.test(await text(t, '#steps li:nth-child(1) b')) && /만지지/.test(await text(t, '#steps li:nth-child(3) b')), '설비용 PC 의 순서가 QR 과 다름');
    await noImg(t, '안내');
    await shot(t, 'guide-handsoff');
    await feed(t, await plain(qr.rows(rgq1({ host: LONG, fam: '123456789', files: 4294967295, contact: '+82 10-0000-0000' }))));
    ck((await text(t, '#result .host')) === LONG, '긴 이름');
    await wide(t, '긴 이름');
    await feed(t, await plain(qr.rows('WIFI:S:office;;')));
    ck((await text(t, '#why')).includes('랜섬 경보기의 QR 이 아닙니다'), '다른 QR 안내');
    await feed(t, Buffer.from('사진 아님'));
    ck((await text(t, '#why')).includes('사진으로 열 수 없습니다'), '사진이 아닌 파일 안내');
    await shot(t, 'guide-typed');
    await t.page.fill('#id8', '12');
    await t.page.keyboard.press('Enter');
    ck((await text(t, '#id-bad')).includes('8자리'), '짧은 사건 번호 안내');
    await t.page.fill('#id8', '7c3a 91e2');
    await t.page.keyboard.press('Enter');
    ck((await text(t, '#result')).includes('7C3A91E2') && await t.page.isVisible('#steps li'), '사건 번호 직접 적기');
    ck([...t.hosts].every((u) => u === `${m.url}guide`), `${t.name}: 안내가 다른 것을 불러옴 ${[...t.hosts]}`);
    await t.done(m.url);
  }
  await m.stop();

  /* 파일로 저장해서, 인터넷 없이, 자바스크립트 없이 */
  const file = pathToFileURL(join(dist, 'guide.html')).href;
  let t = await tab(SIZES[1], '저장한 안내', { offline: true });
  await t.page.goto(file);
  await feed(t, photos[0][1]);
  ck((await text(t, '#result')).includes('7C3A91E2'), '저장한 안내가 인터넷 없이 안 읽음');
  await t.done(file);
  t = await tab(SIZES[1], '자바스크립트 없음', { javaScriptEnabled: false });
  await t.page.goto(file);
  for (const s of ['지금 멈추기', '랜선, 외장 하드', '다시 켜지 말고', '하지 마세요', '끄면 안 되는 설비용 PC', '연락을 받은 담당자']) ck(await t.page.locator(`.page :visible:has-text("${s}")`).count() > 0, `자바스크립트 없이 "${s}" 가 안 보임`);
  ck(await t.page.isHidden('#photo'), '자바스크립트 없이 안 되는 단추가 보임');
  await shot(t, 'guide-nojs');
  await t.page.click('label.to:visible');
  ck(await t.page.locator('.page :visible:has-text("Unplug the network cable")').count() > 0 && await t.page.isHidden('h1[lang=ko]'), '자바스크립트 없이 영어로 안 바뀜');
  await t.page.check('#steps li:nth-child(1) input');
  await t.done(file);
  qr.done();
}
await browser.close();
console.log(`잰 값: ${JSON.stringify(num)}`);
console.log(errs.length ? `화면 검사 실패 ${errs.length}개\n${errs.join('\n')}` : '화면 검사 통과');
process.exit(errs.length ? 1 : 0);
