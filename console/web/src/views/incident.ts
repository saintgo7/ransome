/* 사건 한 건: 무슨 일, 할 일, 점수, 시간 순서, 파일, 프로그램, 분석, 처리 */
import { api, type Detail } from '../api';
import { badge, bar, failed, famWords, incState, levelName, loading, notice, scale, type View } from '../common';
import { FAMS, STEPS, STRONG_AT } from '../core/words';
import { h, swap, type Child } from '../dom';
import { num, p, recall, remember, t, when, clock } from '../i18n';
import { live } from '../live';
import { fieldName, hypothesis, place, story } from '../story';

const msg = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** 분석이 없을 때의 순서 */
const baseSteps = (level: number): number[] => (level >= 2 ? [1, 2, 3, 4, 5, 6, 7] : [8, 5, 6]);

function steps(d: Detail): HTMLElement {
  const key = `rg.steps.${d.id}`, done = new Set(recall(key).split(',').filter(Boolean));
  const from = d.analysis?.steps.length ? d.analysis.steps : baseSteps(d.level);
  return h('section', { class: 'sheet steps' }, h('h2', {}, t('d_steps')),
    h('ol', {}, from.map((n) => {
      const text = STEPS[n - 1], box = h('input', { type: 'checkbox', checked: done.has(String(n)), onchange: () => {
        if (box.checked) done.add(String(n)); else done.delete(String(n));
        remember(key, [...done].join(','));
      } });
      return text ? h('li', {}, h('label', {}, box, h('span', {}, p(text)))) : null;
    })),
    h('p', { class: 'soft noprint' }, `${t(d.analysis?.steps.length ? 'd_steps_from' : 'd_steps_base')} ${t('d_steps_save')}`));
}

function what(d: Detail): HTMLElement {
  const r = d.report, lines = r ? story(r) : [];
  return h('section', { class: 'sheet what' }, h('h2', {}, t('d_what')),
    h('p', { class: 'lead' }, d.files ? t('files_est', { n: num(d.files) }) : t('files_0')),
    lines.length ? h('ul', {}, lines.map((s) => h('li', {}, s))) : h('p', {}, d.summary || famWords(d.fam) || t('no_signs')),
    r ? null : h('p', { class: 'soft' }, t('d_noreport')),
    r?.test ? notice('info', t('inc_test')) : null);
}

function score(d: Detail): HTMLElement | null {
  const r = d.report;
  if (!r) return null;
  const strong = r.fam.slice(0, 5).filter((n) => n >= STRONG_AT).length;
  return h('section', { class: 'sheet score' }, h('h2', {}, t('d_score')),
    h('p', { class: 'now' }, h('b', {}, t('d_total', { n: r.total })), h('span', {}, t('d_strong', { n: strong }))), scale(r.total),
    h('table', {}, h('tbody', {}, FAMS.map((f, i) => {
      const v = r.fam[i] ?? 0;
      return h('tr', { class: `${v ? 'on' : ''}${i === 5 ? ' minor' : ''}` }, h('th', { scope: 'row' }, p(f.name)), h('td', {}, bar(v, f.cap)), h('td', { class: 'num' }, h('b', {}, v), ` / ${f.cap}`));
    }))),
    h('details', { class: 'noprint' }, h('summary', {}, t('d_rules')),
      h('ul', {}, (['d_rule1', 'd_rule2', 'd_rule3', 'd_rule_more', 'd_held'] as const).map((k) => h('li', {}, t(k))))));
}

function timeline(d: Detail): HTMLElement {
  const r = d.report;
  let items = d.timeline.map((x) => ({ at: x.at, level: x.level, text: x.text || (x.level === null ? x.kind : t('d_level_to', { l: levelName(x.level) })) }));
  if (!items.length && r) items = r.timeline.map((x) => ({ at: (r.timeline[0] ? d.opened || r.wall : r.wall) + x.dt, level: x.level, text: t('d_level_to', { l: levelName(x.level) }) }));
  items.sort((a, b) => a.at - b.at);
  return h('section', { class: 'sheet time' }, h('h2', {}, t('d_time')),
    items.length ? h('ol', {}, items.map((x) => h('li', {}, h('time', { title: when(x.at) }, clock(x.at)), h('span', { class: `dot lv${x.level ?? ''}`, 'aria-hidden': 'true' }), h('span', { class: 'say' }, x.text)))) : h('p', { class: 'soft' }, t('d_time_none')));
}

const none = (k: 'd_paths_none' | 'd_susp_none' | 'd_cmds_none'): HTMLElement => h('p', { class: 'soft' }, t(k));
/* 인쇄는 한 줄씩이라 긴 경로의 가운데를 줄인다(끝의 파일 이름이 남게) */
const path = (s: string): Child[] => [h('code', { class: 'noprint' }, s), h('code', { class: 'onlyprint' }, s.length > 46 ? `${s.slice(0, 12)}…${s.slice(-24)}` : s)];

function files(d: Detail): HTMLElement | null {
  const paths = d.report?.paths;
  if (!paths) return null;
  return h('section', { class: 'sheet files' }, h('h2', {}, t('d_paths')),
    paths.length ? [h('ul', { class: 'paths' }, paths.map((s) => h('li', {}, path(s)))), paths.length > 5 ? h('p', { class: 'onlyprint' }, t('d_more', { n: paths.length - 5 })) : null, paths.some((s) => s.includes('%U%')) ? h('p', { class: 'soft noprint' }, t('d_paths_note')) : null] : none('d_paths_none'));
}

function programs(d: Detail): HTMLElement | null {
  const r = d.report;
  if (!r) return null;
  return h('section', { class: 'sheet progs' }, h('h2', {}, t('d_susp')),
    r.suspects.length ? h('ul', { class: 'susp' }, r.suspects.map((s) => h('li', {}, path(s.image), h('p', {}, [t('d_susp_at', { loc: place(s.loc) }), t('d_susp_age', { n: num(s.age) }), t('d_susp_wr', { n: num(s.wr) }), t('d_susp_pid', { n: s.pid })].join(', '))))) : none('d_susp_none'),
    h('h2', {}, t('d_cmds')),
    r.cmds.length ? h('ul', { class: 'cmds' }, r.cmds.map((s) => h('li', {}, h('code', {}, s)))) : none('d_cmds_none'));
}

export function incident(id: string): View {
  const body = h('div', { class: 'detail' }), head = h('div', { class: 'detail-head' }), told = h('div', { class: 'told noprint', role: 'status' });
  const top = h('p', { class: 'back noprint' }, h('a', { href: '#/incidents' }, t('inc_back')));
  const el = h('div', { class: 'view-incident' }, h('div', { class: 'wrap page' }, top, told, head), h('div', { class: 'dado' }, h('div', { class: 'wrap' }, body)));
  let d: Detail | null = null, seen = '', run = 0, busy = false, anaError = '';

  const note = h('textarea', { id: 'note', rows: 3, maxlength: 1000, placeholder: t('d_note_ph') });
  const ack = h('button', { type: 'button', class: 'btn', onclick: () => void mark('ack') }, t('d_ack'));
  const close = h('button', { type: 'button', class: 'btn quiet', onclick: () => void mark('close') }, t('d_close'));
  const act = h('section', { class: 'sheet act noprint' }, h('h2', {}, t('d_act')), h('p', {}, h('label', { for: 'note' }, t('d_note')), note), h('p', { class: 'btns' }, ack, close), h('p', { class: 'soft' }, t('d_close_note')));

  async function mark(kind: 'ack' | 'close'): Promise<void> {
    ack.disabled = close.disabled = true;
    try {
      await api.mark(id, kind, note.value.trim());
      note.value = '';
      swap(told, notice('info', t(kind === 'ack' ? 'd_acked' : 'd_closed')));
      await load();
    } catch (e) {
      swap(told, notice('bad', msg(e)));
    }
    ack.disabled = close.disabled = false;
  }

  async function analyze(): Promise<void> {
    busy = true; anaError = '';
    draw();
    try { const a = await api.analyze(id); if (d) d = { ...d, analysis: a }; } catch (e) { anaError = msg(e); }
    busy = false;
    draw();
  }

  function analysis(x: Detail): HTMLElement {
    const a = x.analysis, again = h('button', { type: 'button', class: 'btn quiet noprint', disabled: busy, onclick: () => void analyze() }, t(a ? 'd_ana_re' : 'd_ana_go'));
    const kids: Child[] = [h('h2', {}, t('d_ana'))];
    if (a) {
      const hyp = hypothesis(a.hyp);
      kids.push(h('p', { class: 'lead' }, t(a.verdict === 'ransom_likely' ? 'v_ransom' : a.verdict === 'benign_likely' ? 'v_benign' : 'v_unclear')),
        h('p', { class: 'sum' }, a.summary), hyp ? h('p', {}, t('d_hyp', { x: hyp })) : null,
        a.evidence.length ? h('dl', { class: 'evid' }, a.evidence.map((e) => h('div', {}, h('dt', { title: e.field }, fieldName(e.field)), h('dd', {}, e.text)))) : null,
        h('p', { class: 'soft' }, [t(a.source === 'model' ? 'd_src_model' : 'd_src_template'), t('d_conf', { n: a.confidence })].join(', ')));
    } else kids.push(h('p', { class: 'soft' }, t('d_ana_none')));
    kids.push(busy ? loading(t('d_ana_busy')) : null, anaError ? notice('bad', anaError) : null, h('p', { class: 'soft noprint' }, t('d_ana_note')), again);
    return h('section', { class: 'sheet ana' }, kids);
  }

  function draw(): void {
    if (!d) return;
    const x = d, no = x.report?.incidentId || x.id;
    swap(head, badge(x.level, 'big'), h('div', { class: 'who' }, h('h1', {}, x.host), h('p', {}, h('b', {}, incState(x)), `, ${t('inc_no', { n: no })}`, x.report?.os ? `, Windows ${x.report.os}` : ''), h('p', { class: 'soft' }, `${t('inc_opened')} ${when(x.opened)}, ${t('inc_updated')} ${when(x.updated)}`)),
      h('button', { type: 'button', class: 'btn quiet noprint', onclick: () => window.print() }, t('inc_print')));
    act.hidden = x.state === 'closed';
    ack.hidden = x.state !== 'open';
    /* 처리 칸은 다시 만들지 않는다(쓰던 메모와 커서가 남는다). 좁은 화면과 인쇄에서는 할 일이 앞에 온다 */
    const left = h('div', { class: 'col' }, what(x), analysis(x), files(x)), right = h('div', { class: 'col' }, steps(x), score(x), timeline(x), programs(x));
    const old = body.querySelector('.cols');
    const cols = h('div', { class: 'cols' }, left, right);
    if (old) old.replaceWith(cols); else swap(body, cols, act, h('dl', { class: 'sign onlyprint' }, h('div', {}, h('dt', {}, t('d_sign'))), h('div', {}, h('dt', {}, t('d_sign_at')))));
  }

  async function load(): Promise<void> {
    const mine = ++run;
    if (!d) swap(body, loading());
    try {
      const got = await api.incident(id);
      if (mine !== run) return;
      if (d && !got.analysis && d.analysis) got.analysis = d.analysis;
      d = got;
      seen = stamp();
      draw();
    } catch (e) {
      if (mine !== run) return;
      if (d) swap(told, failed(msg(e), () => { swap(told); void load(); })); else swap(body, failed(msg(e), () => void load()));
    }
  }
  const stamp = (): string => { const i = live.incidents.get(id); return i ? `${i.updated}.${i.level}.${i.state}.${i.files}` : ''; };
  void load();
  return { el, title: t('inc_title'), update() { if (d && stamp() !== seen) { seen = stamp(); void load(); } }, done() { run++; } };
}
