// 화면 개발·시험용 모의 콘솔 서버(C8). 노드 표준 라이브러리만 쓴다.
// node dev/mock.mjs [--port 8479] [--scene normal|empty|stress|demo] [--prefix /console/]   암호: mock
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
export const PASSWORD = 'mock';
export const NASTY = '<img src=x onerror=alert(1)>';
export const LONG = '가나다라마바사아자차카타파하회계부서공용컴퓨터일이삼사오육칠팔구';
const CSP = "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; frame-ancestors 'none'";
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };
const MIN = 60_000, HOUR = 60 * MIN;
const hex = (n, w) => n.toString(16).padStart(w, '0');
const STATE = ['ok', 'caution', 'warning', 'danger'];
const mask = (fam) => fam.reduce((m, v, i) => (v > 0 ? m | (1 << i) : m), 0);

export function agent(n, o = {}) {
  const level = o.level ?? 0, now = Date.now();
  return { agent_id: hex(n, 16), host: `PC-${n}`, os: n % 3 ? '7' : 'XP', level, state: STATE[level], total: [0, 45, 95, 130][level], fam_mask: [0, 33, 9, 11][level], files_est: [0, 2, 14, 37][level], mm_60: 0, agent_ver: '1.0', portable: false, test: false, last_seen: now - (n % 50) * 1000, first_seen: now - 20 * 24 * HOUR, note: '', ...o };
}

const FAM = [[0, 0, 0, 0, 0, 0, 0, 0, 0], [15, 0, 0, 0, 0, 20, 0, 0, 10], [50, 0, 0, 25, 0, 20, 0, 0, 0], [50, 55, 0, 25, 0, 20, 15, 0, 0]];
export function incident(id, o = {}) {
  const level = o.level ?? 3, opened = o.opened ?? Date.now() - id * HOUR, fam = FAM[level];
  return { id, agent_id: hex(id, 16), host: `PC-${id}`, opened, updated: opened + 4 * MIN, level, state: 'open', files_est: [0, 2, 14, 37][level], fam_mask: mask(fam), summary: level === 3 ? '문서 내용이 망가지고 미끼 파일이 바뀌었습니다.' : level === 2 ? '문서 이름이 줄줄이 바뀌고 있습니다.' : '짧은 시간에 여러 폴더의 문서가 바뀌었습니다.', ...o };
}

function report(i, big = false) {
  const fam = big ? [60, 55, 50, 40, 40, 20, 15, 5, 30] : FAM[i.level], feat = Array(40).fill(0);
  Object.assign(feat, { 1: 41, 5: 6, 9: i.level > 1 ? 23 : 1, 10: 37, 19: 18, 23: i.level === 3 ? 2 : 0, 31: 4200, 32: 48, 33: 4, 35: 86400, 36: 33 });
  const names = ['바탕 화면\\견적서_2026.xlsx', '문서\\거래처 연락처.hwp', '문서\\회계\\12월 급여대장.xlsx', '문서\\도면\\A동 배치도.pdf', '사진\\현장_0412.jpg', '문서\\계약\\유지보수 계약서.docx', '문서\\회의록.docx', '바탕 화면\\재고표.xls'];
  return {
    schema: 'RGI1', incident_id: hex((0x7c3a91e2 + Number(i.id) * 7919) >>> 0, 8), agent_id: i.agent_id, host: i.host, os_code: 51, wall: i.updated, level: i.level, total: fam.reduce((a, b) => a + b, 0), fam, feat,
    timeline: [{ dt_ms: 0, level: 1 }, { dt_ms: 2200, level: 2 }, { dt_ms: 5100, level: 3 }].slice(0, i.level),
    paths: big ? Array.from({ length: 20 }, (_, n) => `C:\\Users\\%U%\\문서\\${'아주 긴 폴더 이름\\'.repeat(12)}${n === 2 ? NASTY : `보고서${n}.docx`}`) : names.map((n) => `C:\\Users\\%U%\\${n}`),
    suspects: i.level > 1 ? Array.from({ length: big ? 3 : 1 }, (_, n) => ({ image: big && n === 1 ? NASTY : 'C:\\Users\\%U%\\AppData\\Local\\Temp\\update_helper.exe', pid: 2184 + n, age_s: 48, wr_kbps: 4200, loc: 4 })) : [],
    cmds: big ? Array(5).fill(`powershell -command "${'모의 명령줄 '.repeat(40)}"`) : [], caps: 33, test_flag: 1,
  };
}
export function analysis(i, big = false) {
  const bad = i.level === 3;
  if (big) return { schema: 'RGA1', source: 'model', verdict: 'ransom_likely', benign_hypothesis: 'none', evidence: Array.from({ length: 5 }, (_, n) => ({ field: `paths[${n}]`, text: `${NASTY} 문서의 속이 망가진 채로 발견되었습니다. `.repeat(3) })), summary_ko: '여러 폴더에서 문서의 속이 빠르게 망가졌습니다. '.repeat(16).slice(0, 400), next_steps: [1, 2, 3, 4, 5, 6, 7, 8], confidence: 88 };
  return {
    schema: 'RGA1', source: 'template', verdict: bad ? 'ransom_likely' : 'unclear', benign_hypothesis: bad ? 'none' : 'cleanup',
    evidence: bad ? [{ field: 'feat.mm_60', text: '1분 사이에 문서 23개의 속이 망가졌습니다.' }, { field: 'fam.F2', text: '아무도 쓰지 않는 미끼 파일 2개가 바뀌었습니다.' }, { field: 'suspects[0].image', text: '임시 폴더의 update_helper.exe 가 파일을 많이 쓰고 있었습니다.' }] : [{ field: 'fam.F6', text: '짧은 시간에 여러 폴더가 바뀌었습니다.' }],
    summary_ko: bad ? `${i.host} 에서 문서의 속이 빠르게 망가지고 미끼 파일까지 바뀌었습니다. 여러 폴더에서 같은 일이 이어졌으므로 그 PC 를 바로 멈추고 랜선을 뽑는 것이 먼저입니다.` : `${i.host} 에서 여러 폴더의 문서가 바뀌었습니다. 파일 정리 같은 정상 작업일 수 있으니 사용자에게 먼저 물어보십시오.`,
    next_steps: bad ? [1, 2, 4, 5, 3, 6, 7] : [8, 5, 6], confidence: bad ? 88 : 40,
  };
}

const ROOMS = ['회계-PC1', '회계-PC2', '회계-PC3', '총무-PC1', '총무-PC2', '현장사무실', '도면실-01', '도면실-02', '도면실-03', '포장라인-제어', '창고-재고', '소장실'];
function scene(name) {
  if (name === 'empty') return { agents: [], incidents: [] };
  if (name === 'stress') {
    const s = [3, 2, 1];
    return {
      agents: Array.from({ length: 1000 }, (_, n) => agent(n + 1, n < 3 ? { level: s[n], host: n === 0 ? LONG : n === 1 ? NASTY : 'PC 이름 없음' } : { host: n % 97 === 5 ? LONG.slice(0, 31) + (n % 10) : `${['본사', '공장', '연구소'][n % 3]}-${String(n).padStart(4, '0')}`, ...(n % 60 === 7 ? { state: 'silent', last_seen: Date.now() - n * MIN } : n % 100 === 9 ? { state: 'stopped', last_seen: Date.now() - n * MIN } : {}) })),
      incidents: Array.from({ length: 1000 }, (_, n) => incident(1000 - n, { opened: Date.now() - n * HOUR - 5 * MIN, level: n % 3 ? 1 + (n % 2) : 3, state: n < 3 ? 'open' : n % 5 === 1 ? 'acked' : 'closed', agent_id: hex((n % 1000) + 1, 16), host: n === 0 ? LONG : n === 1 ? NASTY : `공장-${n}`, summary: n === 2 ? `${NASTY}${'가'.repeat(300)}` : incident(1, { level: n % 3 ? 1 : 3 }).summary })),
    };
  }
  const agents = ROOMS.map((host, n) => agent(n + 1, { host }));
  Object.assign(agents[2], { level: 3, state: 'danger', total: 165, fam_mask: 123, files_est: 37, last_seen: Date.now() - 4000, test: true });
  Object.assign(agents[6], { level: 2, state: 'warning', total: 95, fam_mask: 41, files_est: 14 });
  Object.assign(agents[10], { level: 1, state: 'caution', total: 45, fam_mask: 289, files_est: 2 });
  Object.assign(agents[5], { level: 2, state: 'silent', total: 95, fam_mask: 9, files_est: 21, last_seen: Date.now() - 11 * MIN });
  Object.assign(agents[8], { state: 'silent', last_seen: Date.now() - 3 * HOUR });
  Object.assign(agents[4], { state: 'stopped', last_seen: Date.now() - 50 * MIN, portable: true });
  const at = (n, level, o) => incident(o.id, { agent_id: agents[n].agent_id, host: agents[n].host, level, ...o });
  return {
    agents,
    incidents: [at(2, 3, { id: 6, opened: Date.now() - 3 * MIN, updated: Date.now() - 20_000 }), at(6, 2, { id: 5, opened: Date.now() - 9 * MIN, updated: Date.now() - 2 * MIN }), at(5, 2, { id: 4, opened: Date.now() - 16 * MIN, updated: Date.now() - 11 * MIN, files_est: 21, state: 'acked' }), at(10, 1, { id: 3, opened: Date.now() - 22 * MIN, updated: Date.now() - 21 * MIN }), at(0, 1, { id: 2, opened: Date.now() - 27 * HOUR, updated: Date.now() - 27 * HOUR, state: 'closed' }), at(9, 2, { id: 1, opened: Date.now() - 75 * HOUR, updated: Date.now() - 74 * HOUR, state: 'closed', files_est: 6 })],
  };
}

/** fault: '' | slow | broken | html | error. 실제 서버처럼 다시 만들면 로그인은 풀린다 */
export async function startMock({ port = 0, scene: name = 'normal', prefix = '/', dist = join(here, '..', 'dist'), data = scene(name === 'demo' ? 'normal' : name), quiet = true } = {}) {
  const demo = name === 'demo', sessions = new Set(), streams = new Set(), seen = [];
  let fault = '', wrong = 0;
  const root = resolve(dist), guide = existsSync(join(root, 'guide.html')) ? readFileSync(join(root, 'guide.html'), 'utf8') : '';
  const sums = (tag) => [...guide.matchAll(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, 'g'))].map((m) => ` 'sha256-${createHash('sha256').update(m[1]).digest('base64')}'`).join('');
  const guideCsp = CSP.replace("style-src 'self'", `style-src 'self'${sums('style')}`).replace("script-src 'self'", `script-src 'self'${sums('script')}`);

  const server = createServer(async (req, res) => {
    const send = (code, body, type = 'application/json', extra = {}) => {
      res.writeHead(code, { 'Content-Type': type, 'Content-Security-Policy': CSP, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', ...extra });
      res.end(typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body));
    };
    const fail = (code, error, message) => send(code, { error, message });
    try {
      const url = new URL(req.url ?? '/', 'http://mock');
      seen.push(`${req.method} ${url.pathname}`);
      if (!quiet) console.log(req.method, req.url);
      /* 앞부분이 붙지 않은 요청은 대리 서버가 이쪽으로 보내지 않는다 */
      if (!url.pathname.startsWith(prefix)) return send(404, 'outside prefix', 'text/plain');
      const path = `/${url.pathname.slice(prefix.length)}`;
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = Buffer.concat(chunks);
      if (!path.startsWith('/api/')) {
        const file = normalize(join(root, path === '/' ? 'index.html' : path === '/guide' ? 'guide.html' : path));
        if (!file.startsWith(root) || !existsSync(file) || !MIME[extname(file)]) return send(404, 'not found', 'text/plain');
        return send(200, readFileSync(file), MIME[extname(file)], file.endsWith('guide.html') ? { 'Content-Security-Policy': guideCsp } : {});
      }
      const p = path.slice(5), post = req.method === 'POST';
      if (fault === 'slow') await new Promise((r) => setTimeout(r, 7000));
      if (fault === 'broken') return send(200, '{"agents": [{');
      if (fault === 'html') return send(200, '<html><b>proxy</b></html>', 'text/html');
      if (fault === 'error') return fail(500, 'internal', '콘솔 안에서 문제가 생겼습니다.');
      if (p === 'health') return send(200, { ok: true, version: '1.0.0', demo });
      if (p === 'login' && post) {
        if (++wrong > 5) return fail(429, 'too_many', '잠시 뒤 다시 해 주십시오.');
        if (JSON.parse(body.toString()).password !== PASSWORD) return fail(401, 'bad_password', '암호가 맞지 않습니다.');
        wrong = 0;
        const s = createHash('sha256').update(String(Math.random())).digest('hex');
        sessions.add(s);
        return send(200, { ok: true }, 'application/json', { 'Set-Cookie': `rg=${s}; HttpOnly; SameSite=Strict; Path=/` });
      }
      if (!demo && !sessions.has(/rg=(\w+)/.exec(req.headers.cookie ?? '')?.[1])) return fail(401, 'login_required', '로그인이 필요합니다.');
      if (p === 'stream') {
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store' });
        res.write(': ok\n\n');
        streams.add(res);
        req.on('close', () => streams.delete(res));
        res.on('close', () => streams.delete(res));
        return undefined;
      }
      if (p === 'agents') return send(200, data.agents);
      if (p === 'incidents' && !post) {
        const limit = Number(url.searchParams.get('limit') ?? 100), before = Number(url.searchParams.get('before') ?? Infinity);
        return send(200, data.incidents.filter((i) => i.id < before).slice(0, limit));
      }
      const m = /^(incidents|analyze)\/(\d+)(?:\/(ack|close))?$/.exec(p);
      if (m) {
        const i = data.incidents.find((x) => x.id === Number(m[2]));
        if (!i) return fail(404, 'not_found', '그런 사건이 없습니다.');
        if (m[1] === 'analyze') return post ? send(200, (i.analysis = analysis(i, name === 'stress'))) : fail(405, 'method', '받지 않는 요청입니다.');
        if (post && m[3]) {
          if (!demo) {
            i.state = m[3] === 'ack' ? 'acked' : 'closed';
            (i.log ??= []).push({ at: Date.now(), kind: m[3], level: null, text: `${m[3] === 'ack' ? '확인함' : '사건 닫음'}: ${JSON.parse(body.toString()).note}` });
          }
          return send(200, { ok: true });
        }
        const r = i.id === 5 && name !== 'stress' ? null : report(i, name === 'stress');
        const say = ['', '평소와 다른 파일 변경이 시작되었습니다', '랜섬웨어일 수 있습니다', '랜섬웨어로 보입니다'];
        if (r && i.id === 4 && name !== 'stress') { r.feat.fill(0); r.feat[0] = 12; r.fam = [25, 30, 0, 10, 0, 5, 0, 0, 0]; r.total = 70; } // 점수는 있는데 세부 숫자가 없는 기록
        const { log = [], analysis: a = i.level === 3 ? analysis(i, name === 'stress') : null, ...row } = i;
        const steps = [1, 2, 3].slice(0, i.level).map((l, n) => ({ at: i.opened + n * 2600, kind: 'level', level: l, text: say[l] }));
        if (name === 'stress') for (let n = 0; n < 60; n++) steps.push({ at: i.opened + 60_000 + n * 1000, kind: 'alert', level: i.level, text: `다시 알림 ${n + 1}` });
        return send(200, { ...row, report: r, analysis: a, timeline: [...steps, ...log] });
      }
      if (p === 'qr/decode' && post) {
        if (body.length < 200) return fail(422, 'no_qr', 'QR 을 찾지 못했습니다.');
        const bad = body.includes('BADCRC'), text = `RG1 L3 2026-12-10 09:41 시연-PC\nF:12 N:10 ID:7C3A91E2 C:${bad ? '0000' : 'C8F5'}\n1 지금 멈추기 누르기(안 되면 전원 10초)\n2 랜선/외장하드/USB 뽑기\n3 다시 켜지 말고 담당자에게 전화\n061-000-0000\n`;
        return send(200, { text, parsed: { level: 3, time: '2026-12-10 09:41', host: '시연-PC', fam: '12', files: 10, id: '7C3A91E2', crc_ok: !bad } });
      }
      if (p === 'bundle/verify' && post) {
        if (body.subarray(0, 2).toString() !== 'PK') return fail(400, 'bad_zip', 'zip 파일이 아닙니다.');
        const bad = body.includes('BAD');
        return send(200, bad ? { ok: false, version: 3, key: 'UNKNOWN', problems: [{ path: 'MANIFEST.sig', kind: 'signature' }, { path: 'RANSOME/rgagent.exe', kind: 'hash' }, { path: `RANSOME/${NASTY}.lnk`, kind: 'shortcut' }, { path: 'autorun.inf', kind: 'autorun' }] } : { ok: true, version: 3, key: 'DEV', problems: [] });
      }
      if (p === 'key') return send(200, { site_name: '시연 사업장', site_key: '0123456789abcdef'.repeat(4), lan_enable: 1 });
      return fail(404, 'not_found', '없는 주소입니다.');
    } catch (e) {
      if (!res.headersSent) return fail(400, 'bad_request', String(e)); else res.end();
    }
    return undefined;
  });
  server.keepAliveTimeout = 1000;
  await new Promise((ok, no) => { server.once('error', no); server.listen(port, '127.0.0.1', () => ok(undefined)); });
  const emit = (event, v) => { for (const s of streams) s.write(`event: ${event}\ndata: ${JSON.stringify(v)}\n\n`); };
  const put = (rows, key, v) => { const at = rows.findIndex((x) => x[key] === v[key]); if (at < 0) rows.unshift(v); else rows[at] = v; };
  return {
    port: server.address().port, prefix, data, seen,
    get url() { return `http://127.0.0.1:${this.port}${prefix}`; },
    get streams() { return streams.size; },
    fault: (f) => { fault = f; },
    agent: (v) => { put(data.agents, 'agent_id', v); emit('agent', v); },
    incident: (v) => { put(data.incidents, 'id', v); emit('incident', v); },
    raw: (s) => { for (const x of streams) x.write(s); },
    stop: () => new Promise((ok) => { server.close(() => ok(undefined)); server.closeAllConnections(); }),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const arg = (k, d) => { const i = process.argv.indexOf(`--${k}`); return i < 0 ? d : process.argv[i + 1]; };
  const m = await startMock({ port: Number(arg('port', 8479)), scene: arg('scene', 'normal'), prefix: arg('prefix', '/'), quiet: false });
  console.log(`모의 콘솔 ${m.url} (암호: ${PASSWORD})`);
  /* 살아 있는 것처럼 소식을 보낸다 */
  setInterval(() => { const a = m.data.agents[Math.floor(Math.random() * m.data.agents.length)]; if (a && a.state !== 'silent' && a.state !== 'stopped') m.agent({ ...a, last_seen: Date.now() }); }, 2000);
}
