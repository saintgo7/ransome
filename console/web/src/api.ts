/* 콘솔 서버와 말하기(C8). 답은 믿지 않고 모양을 맞춰 읽는다. 주소는 모두 상대 경로(앞에 /console/ 같은 것이 붙어도 돈다) */
import { currentLang, t } from './i18n';
import { famDigits, parseRgq1, type Rgq1 } from './core/rgq1';

export type State = 'danger' | 'warning' | 'caution' | 'silent' | 'stopped' | 'ok';
const BY_LEVEL: readonly State[] = ['ok', 'caution', 'warning', 'danger'];

export interface Agent {
  id: string; host: string; os: string; level: number; state: State; total: number; fam: number[]; files: number;
  ver: string; portable: boolean; test: boolean; lastSeen: number; firstSeen: number; note: string;
}
export interface Incident {
  id: string; agentId: string; host: string; opened: number; updated: number; level: number;
  state: 'open' | 'acked' | 'closed'; files: number; fam: number[]; summary: string;
}
export interface Suspect { image: string; pid: number; age: number; wr: number; loc: number }
export interface Report {
  incidentId: string; level: number; total: number; fam: number[]; feat: number[]; wall: number; os: string;
  timeline: { dt: number; level: number }[]; paths: string[]; suspects: Suspect[]; cmds: string[]; test: boolean;
}
export interface Analysis {
  source: 'template' | 'model'; verdict: 'ransom_likely' | 'benign_likely' | 'unclear'; hyp: string;
  evidence: { field: string; text: string }[]; summary: string; steps: number[]; confidence: number;
}
export interface Detail extends Incident {
  report: Report | null;
  timeline: { at: number; kind: string; level: number | null; text: string }[];
  analysis: Analysis | null;
}
export interface QrResult { text: string; parsed: Rgq1 | null }
export interface BundleResult { ok: boolean; version: string; key: string; problems: { path: string; kind: string }[] }

export class ApiError extends Error {
  /** status 0 = 서버에 닿지 않음, -1 = 너무 늦음 */
  constructor(readonly status: number, message: string) { super(message); }
}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : {});
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '');
const int = (v: unknown): number => {
  const n = typeof v === 'string' ? Number(v) : v;
  return typeof n === 'number' && Number.isFinite(n) ? Math.max(0, Math.trunc(n)) : 0;
};
const yes = (v: unknown): boolean => v === true || v === 1;
const lvl = (v: unknown): number => Math.min(3, int(v));
const maskFams = (m: number): number[] => [1, 2, 3, 4, 5, 6, 7, 8, 9].filter((f) => (m >> (f - 1)) & 1);

const OS: Record<string, string> = { '51': 'XP', '60': 'Vista', '61': '7', '62': '8', '63': '8.1', '100': '10 / 11' };
const osName = (v: unknown): string => {
  const s = str(v);
  return OS[s] ?? (s === '0' ? '' : s.replace(/^Windows\s+/i, ''));
};
/* 판 번호는 글자이거나 주×256+부 */
const version = (v: unknown): string => (typeof v === 'number' ? `${v >> 8}.${v & 255}` : str(v));

export function toAgent(v: unknown): Agent | null {
  const o = obj(v), id = str(o['agent_id']);
  if (!id) return null;
  const level = lvl(o['level']), s = str(o['state']);
  return {
    id, host: str(o['host']) || id, os: osName(o['os']), level,
    state: ['danger', 'warning', 'caution', 'silent', 'stopped', 'ok'].includes(s) ? (s as State) : BY_LEVEL[level] ?? 'ok',
    total: int(o['total']), fam: maskFams(int(o['fam_mask'])), files: int(o['files_est']), ver: version(o['agent_ver']),
    portable: yes(o['portable']), test: yes(o['test']), lastSeen: int(o['last_seen']), firstSeen: int(o['first_seen']), note: str(o['note']),
  };
}

export function toIncident(v: unknown): Incident | null {
  const o = obj(v), id = str(o['id']), s = str(o['state']);
  if (!id) return null;
  return {
    id, agentId: str(o['agent_id']), host: str(o['host']) || str(o['agent_id']) || id, opened: int(o['opened']), updated: int(o['updated']),
    level: lvl(o['level']), state: s === 'acked' || s === 'closed' ? s : 'open', files: int(o['files_est']), fam: maskFams(int(o['fam_mask'])), summary: str(o['summary']),
  };
}

function toReport(v: unknown): Report | null {
  const o = obj(v);
  if (!('fam' in o) && !('paths' in o)) return null;
  return {
    incidentId: str(o['incident_id']).toUpperCase(), level: lvl(o['level']), total: int(o['total']), wall: int(o['wall']), os: osName(o['os_code']),
    fam: Array.from({ length: 9 }, (_, i) => int(arr(o['fam'])[i])), feat: Array.from({ length: 40 }, (_, i) => int(arr(o['feat'])[i])),
    timeline: arr(o['timeline']).map(obj).map((x) => ({ dt: int(x['dt_ms']), level: lvl(x['level']) })),
    paths: arr(o['paths']).map(str).filter(Boolean).slice(0, 50),
    suspects: arr(o['suspects']).map(obj).map((x) => ({ image: str(x['image']), pid: int(x['pid']), age: int(x['age_s']), wr: int(x['wr_kbps']), loc: int(x['loc']) })).filter((x) => x.image).slice(0, 10),
    cmds: arr(o['cmds']).map(str).filter(Boolean).slice(0, 10), test: yes(o['test_flag']),
  };
}

function toAnalysis(v: unknown): Analysis | null {
  const o = obj(v), verdict = str(o['verdict']);
  if (!verdict) return null;
  return {
    source: o['source'] === 'model' ? 'model' : 'template',
    verdict: verdict === 'ransom_likely' || verdict === 'benign_likely' ? verdict : 'unclear', hyp: str(o['benign_hypothesis']) || 'none',
    evidence: arr(o['evidence']).map(obj).map((x) => ({ field: str(x['field']), text: str(x['text']) })).slice(0, 10), summary: str(o['summary_ko']),
    steps: [...new Set(arr(o['next_steps']).map(int))].filter((n) => n >= 1 && n <= 8), confidence: Math.min(100, int(o['confidence'])),
  };
}

function toDetail(v: unknown): Detail | null {
  const o = obj(v), base = toIncident(v);
  if (!base) return null;
  return {
    ...base, report: toReport(o['report']), analysis: toAnalysis(o['analysis']),
    timeline: arr(o['timeline']).map(obj).map((x) => ({ at: int(x['at']), kind: str(x['kind']), level: typeof x['level'] === 'number' ? lvl(x['level']) : null, text: str(x['text']) })),
  };
}

/* 콘솔 서버 시계와 이 PC 시계의 차이(ms). 상대 시간 표시에만 쓴다 */
let skew = 0;
export const serverNow = (): number => Date.now() + skew;

let onLogout: () => void = () => {};
export function whenLoggedOut(f: () => void): void { onLogout = f; }

async function call(method: string, path: string, body?: BodyInit, type?: string, wait = 15000): Promise<unknown> {
  const stop = new AbortController(), timer = setTimeout(() => stop.abort(), wait);
  let res: Response, raw: string;
  try {
    res = await fetch(`api/${path}`, { method, signal: stop.signal, credentials: 'same-origin', cache: 'no-store', ...(body === undefined ? {} : { body }), ...(type ? { headers: { 'Content-Type': type } } : {}) });
    raw = await res.text();
  } catch {
    throw stop.signal.aborted ? new ApiError(-1, t('err_slow')) : new ApiError(0, t('err_net'));
  } finally {
    clearTimeout(timer);
  }
  const date = Date.parse(res.headers.get('date') ?? '');
  if (Number.isFinite(date)) skew = Math.abs(date - Date.now()) > 2500 ? date - Date.now() : 0;
  let data: unknown;
  try { data = JSON.parse(raw); } catch { data = undefined; }
  if (res.ok && data !== undefined) return data;
  if (res.status === 401 && path !== 'login') onLogout();
  const said = currentLang() === 'ko' ? str(obj(data)['message']) : '';
  throw new ApiError(res.status, said || (res.status === 404 ? t('err_404') : res.status === 413 ? t('err_413') : t('err_bad', { s: res.status })));
}

const list = <T>(v: unknown, f: (x: unknown) => T | null): T[] => {
  if (!Array.isArray(v)) throw new ApiError(200, t('err_bad', { s: 200 }));
  return v.map(f).filter((x): x is T & {} => x !== null);
};
const json = 'application/json';
const enc = encodeURIComponent;

export const api = {
  async health(): Promise<{ version: string; demo: boolean }> {
    const o = obj(await call('GET', 'health'));
    return { version: str(o['version']), demo: yes(o['demo']) };
  },
  login: (password: string): Promise<unknown> => call('POST', 'login', JSON.stringify({ password }), json),
  agents: async (): Promise<Agent[]> => list(await call('GET', 'agents'), toAgent),
  incidents: async (before?: string): Promise<Incident[]> => list(await call('GET', `incidents?limit=100${before ? `&before=${enc(before)}` : ''}`), toIncident),
  async incident(id: string): Promise<Detail> {
    const d = toDetail(await call('GET', `incidents/${enc(id)}`));
    if (!d) throw new ApiError(200, t('err_bad', { s: 200 }));
    return d;
  },
  mark: (id: string, act: 'ack' | 'close', note: string): Promise<unknown> => call('POST', `incidents/${enc(id)}/${act}`, JSON.stringify({ note }), json),
  async analyze(id: string): Promise<Analysis> {
    const a = toAnalysis(await call('POST', `analyze/${enc(id)}`, undefined, undefined, 180000));
    if (!a) throw new ApiError(200, t('err_bad', { s: 200 }));
    return a;
  },
  async qr(file: Blob): Promise<QrResult> {
    const o = obj(await call('POST', 'qr/decode', file, file.type || 'application/octet-stream', 60000)), text = str(o['text']), own = parseRgq1(text), q = obj(o['parsed']);
    if (!('id' in q)) return { text, parsed: own };
    const fam = q['fam'];
    return {
      text,
      parsed: {
        level: lvl(q['level']), time: str(q['time']), host: str(q['host']), files: int(q['files']), id: str(q['id']).toUpperCase(), crcOk: yes(q['crc_ok']),
        fam: Array.isArray(fam) ? famDigits(fam.map(str).join('')) : famDigits(str(fam)), actions: own?.actions ?? [], contact: own?.contact ?? '',
      },
    };
  },
  async bundle(file: Blob): Promise<BundleResult> {
    const o = obj(await call('POST', 'bundle/verify', file, 'application/zip', 180000));
    const problems = arr(o['problems']).map(obj).map((x) => ({ path: str(x['path']), kind: str(x['kind']) }));
    return { ok: yes(o['ok']) && problems.length === 0, version: str(o['version']), key: str(o['key']), problems };
  },
  /** rg.ini 에 넣을 줄들. 서버가 글로 주든 항목으로 주든 받는다 */
  async key(): Promise<string> {
    const v = await call('GET', 'key'), o = obj(v);
    const text = str(v) || str(o['ini']) || str(o['text']);
    if (text) return text;
    const lines = ['site_name', 'site_key', 'lan_enable'].filter((k) => k in o).map((k) => `${k}=${o[k] === true ? 1 : str(o[k])}`);
    if (!lines.length) throw new ApiError(200, t('err_bad', { s: 200 }));
    return ['[ransome]', ...lines].join('\n');
  },
};
