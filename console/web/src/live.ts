/* 지금 상태를 들고 있으면서 SSE 로 고친다. 끊기면 목록을 다시 받은 뒤 다시 연결한다 */
import { api, ApiError, serverNow, toAgent, toIncident, type Agent, type Incident } from './api';

export type Conn = 'wait' | 'ok' | 'lost';

const RESYNC = 30000;

class Live {
  readonly agents = new Map<string, Agent>();
  readonly incidents = new Map<string, Incident>();
  conn: Conn = 'wait';
  /** 마지막으로 서버와 맞춘 시각 */
  synced = 0;
  loaded = false;
  moreIncidents = false;
  error = '';

  private source: EventSource | null = null;
  private timer = 0;
  private wait = 1000;
  private run = 0;
  private queued = 0;
  /** 목록을 받는 동안 온 소식. 받은 목록이 더 옛것일 수 있어 뒤에 다시 적용한다 */
  private late: (() => void)[] | null = null;
  private readonly subs = new Set<() => void>();
  private readonly urgent = new Set<() => void>();

  /** 목록이 바뀔 때마다(모아서) */
  on(f: () => void): () => void { this.subs.add(f); return () => this.subs.delete(f); }
  /** 소리·제목처럼 바로 알아야 하는 쪽 */
  onNow(f: () => void): void { this.urgent.add(f); }

  private changed(): void {
    for (const f of this.urgent) f();
    if (this.queued) return;
    this.queued = window.setTimeout(() => { this.queued = 0; for (const f of this.subs) f(); }, 60);
  }

  stop(): void {
    this.run++;
    clearTimeout(this.timer);
    this.source?.close();
    this.source = null;
  }

  reset(): void {
    this.stop();
    this.agents.clear();
    this.incidents.clear();
    Object.assign(this, { conn: 'wait', synced: 0, loaded: false, moreIncidents: false, error: '', wait: 1000 });
  }

  async start(): Promise<void> {
    this.stop();
    const run = this.run;
    if (!await this.sync(run)) return;
    const es = new EventSource('api/stream');
    this.source = es;
    const item = (f: (v: unknown) => void) => (e: MessageEvent<string>): void => {
      let v: unknown;
      try { v = JSON.parse(e.data); } catch { return; /* 깨진 소식 하나는 건너뛴다 */ }
      f(v);
      this.late?.push(() => f(v));
      this.synced = serverNow();
      this.changed();
    };
    es.addEventListener('agent', item((v) => { const a = toAgent(v); if (a) this.agents.set(a.id, a); }));
    es.addEventListener('incident', item((v) => { const i = toIncident(v); if (i) this.incidents.set(i.id, i); }));
    /* 목록을 받은 뒤 연결될 때까지의 소식을 놓치지 않게 곧바로 한 번 더 맞춘다 */
    es.onopen = () => { this.wait = 1000; this.set('ok'); this.again(run, 0); };
    es.onerror = () => this.lost(run);
    /* 연결을 붙잡고만 있는 경우 */
    this.timer = window.setTimeout(() => this.lost(run), 15000);
  }

  /* 놓친 소식과 말없이 죽은 연결을 잡으려고 가끔 전체를 다시 받는다 */
  private again(run: number, ms = RESYNC): void {
    clearTimeout(this.timer);
    this.timer = window.setTimeout(() => { void this.sync(run).then((ok) => { if (ok) this.again(run); }); }, ms);
  }

  private set(c: Conn): void {
    this.conn = c;
    if (c === 'ok') this.error = '';
    this.changed();
  }

  private lost(run: number): void {
    if (run !== this.run) return;
    this.stop();
    this.set('lost');
    this.timer = window.setTimeout(() => void this.start(), this.wait);
    this.wait = Math.min(this.wait * 2, 15000);
  }

  private async sync(run: number): Promise<boolean> {
    const late: (() => void)[] = [];
    this.late = late;
    try {
      const [agents, incidents] = await Promise.all([api.agents(), api.incidents()]);
      if (run !== this.run) return false;
      this.agents.clear();
      for (const a of agents) this.agents.set(a.id, a);
      if (!this.loaded) this.moreIncidents = incidents.length >= 100;
      for (const i of incidents) this.incidents.set(i.id, i);
      for (const f of late) f();
      this.loaded = true;
      this.synced = serverNow();
      this.changed();
      return true;
    } catch (e) {
      if (run !== this.run) return false;
      if (e instanceof ApiError && e.status === 401) { this.stop(); return false; }
      this.error = e instanceof Error ? e.message : '';
      this.lost(run);
      return false;
    } finally {
      if (this.late === late) this.late = null;
    }
  }

  async older(): Promise<void> {
    const ids = [...this.incidents.values()].sort(newest), last = ids[ids.length - 1];
    if (!last) return;
    const got = await api.incidents(last.id);
    this.moreIncidents = got.length >= 100;
    for (const i of got) this.incidents.set(i.id, i);
    this.changed();
  }
}

export function newest(a: Incident, b: Incident): number {
  return b.opened - a.opened || Number(b.id) - Number(a.id) || (a.id < b.id ? 1 : -1);
}

export const live = new Live();
