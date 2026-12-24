#!/bin/bash
# 공개 사이트 검사: HTML 문법, 내부 링크, 외부 주소, 금지 문구, 계약 문구 일치, 시연 점수 계산
cd "$(dirname "$0")/.." || exit 1
SITE=${SITE:-site}
export SITE
for f in "$SITE"/sw.js "$SITE"/assets/*.js; do node --check "$f" || { echo "자바스크립트 문법 오류: $f"; exit 1; }; done

# 상태표의 숫자는 측정 결과에서만 온다
if [ "$SITE" = site ]; then python3 tools/status.py docs/eval/campaign-20261224.json docs/eval/benign-20261224.json docs/eval/fast-20261224.json docs/eval/sweep-20261224.json docs/eval/autostop-20261224.json --check || exit 1; fi
python3 - <<'PY' || exit 1
import json, os, re, sys
import xml.etree.ElementTree as ET
from urllib.parse import unquote

SITE = os.environ['SITE']
NS = 'http://www.w3.org/2000/svg'
VOID = 'area base br col embed hr img input link meta source track wbr'.split()
BLOCK = 'address article aside blockquote details div dl fieldset figure footer form h1 h2 h3 h4 h5 h6 header hr main nav ol p pre section table ul'.split()
BANNED = re.compile(r'차단|100\s*%|완벽|모든\s*랜섬웨어|\bblock(?:s|ed|ing)?\b|\bperfect|\b(?:all|every|any) ransomware|\bguarantee', re.I)
bad = []

def read(p):
    with open(p, encoding='utf-8') as f:
        return f.read()

files = [os.path.join(d, n) for d, _, ns in os.walk(SITE) for n in ns]
pages, ids = {}, {}
for p in files:
    kind = p.rsplit('.', 1)[-1]
    if os.path.dirname(p) == f'{SITE}/download' and kind != 'html': continue  # 배포 파일
    if kind == 'png': continue  # 프로그램의 실제 화면
    if kind not in ('html', 'js', 'css', 'json', 'svg', 'txt'):
        bad.append(f'{p}: 모르는 종류의 파일'); continue
    s = read(p)
    # 이름공간 말고는 주소가 없어야 한다. "//호스트" 꼴도 외부 주소다
    for m in re.finditer(r'(?:https?|wss?|ftp):/+|["\'(=]\s*//\w', s.replace(NS, ''), re.I):
        bad.append(f'{p}: 외부 주소 {m.group(0)!r}')
    for m in BANNED.finditer(re.sub(r'/\*.*?\*/|:\s*[^;{}]*;', '', s, flags=re.S) if kind == 'css' else s):
        bad.append(f'{p}: 금지 문구 {m.group(0)!r}')
    if kind == 'json':
        try: json.loads(s)
        except ValueError as e: bad.append(f'{p}: {e}')
    if kind == 'svg':
        try: ET.fromstring(s)
        except ET.ParseError as e: bad.append(f'{p}: {e}')
    if kind != 'html':
        continue
    # 모든 요소를 빠짐없이 닫아 쓰기로 했으므로 엄격한 해석기로 읽는다
    if not s.startswith('<!DOCTYPE html>\n'):
        bad.append(f'{p}: 문서 선언 없음')
    try:
        root = ET.fromstring(s)
    except ET.ParseError as e:
        bad.append(f'{p}: HTML 오류 {e}'); continue
    pages[p] = root
    for m in re.finditer(r'<([a-z0-9]+)(?:\s[^<>]*)?/>', s):
        if m.group(1) not in VOID: bad.append(f'{p}: <{m.group(1)}/> 는 닫히지 않는 요소')
    seen = [e.get('id') for e in root.iter() if e.get('id')]
    ids[os.path.normpath(p)] = set(seen)
    for i in {i for i in seen if seen.count(i) > 1}: bad.append(f'{p}: id {i} 가 겹침')
    for e in root.iter():
        kids = [q.tag for q in e.iter() if q is not e]
        if e.tag in ('p', 'h1', 'h2', 'h3', 'h4', 'span', 'summary') and set(kids) & set(BLOCK):
            bad.append(f'{p}: <{e.tag}> 안에 {set(kids) & set(BLOCK)}')
        if e.tag in ('a', 'button') and set(kids) & {'a', 'button', 'input', 'select'}:
            bad.append(f'{p}: <{e.tag}> 안에 누르는 요소')
        if e.tag in ('ul', 'ol') and any(k.tag != 'li' for k in e): bad.append(f'{p}: 목록에 li 가 아닌 것')
        if e.tag == 'img' and e.get('alt') is None: bad.append(f'{p}: alt 없는 그림')
        if e.get('style') or any(a.startswith('on') for a in e.attrib): bad.append(f'{p}: 인라인 style 이나 on* 은 CSP 에 걸린다')
    if root.get('lang') != ('en' if f'{SITE}/en/' in p else 'ko'): bad.append(f'{p}: lang')

# 내부 링크
def target(base, ref):
    ref = unquote(ref.split('?')[0])
    t = os.path.join(SITE, ref.lstrip('/')) if ref.startswith('/') else os.path.join(os.path.dirname(base), ref)
    t = os.path.normpath(t)
    return os.path.join(t, 'index.html') if os.path.isdir(t) else t
links = 0
for p, root in pages.items():
    for e in root.iter():
        for a in ('href', 'src', 'data-src', 'for', 'aria-labelledby', 'aria-describedby'):
            v = e.get(a)
            if v is None or v in ('tel:118', '/console/'): continue  # 콘솔 시연판은 다른 컨테이너가 낸다
            links += 1
            if a in ('for', 'aria-labelledby', 'aria-describedby'): v = '#' + v
            path, _, frag = v.partition('#')
            t = target(p, path) if path else os.path.normpath(p)
            if not os.path.isfile(t): bad.append(f'{p}: 깨진 링크 {v}')
            elif frag and frag not in ids.get(t, ()): bad.append(f'{p}: 없는 자리 {v}')
for f in re.findall(r"'([\w/-]+\.(?:html|css|js|svg))'", read(f'{SITE}/sw.js').split('FILES = [')[1].split(']')[0]):
    if not os.path.isfile(f'{SITE}/{f}'): bad.append(f'sw.js: 없는 파일 {f}')
css = read(f'{SITE}/assets/site.css')
if 'url(' in css or '@import' in css: bad.append('site.css: 바깥 파일을 부른다')
if css.count('{') != css.count('}'): bad.append('site.css: 괄호 짝')

# 프로그램에 나오는 문구는 계약 원본과 글자까지 같아야 한다
strings = {}
for line in read('contracts/strings.tsv').splitlines():
    if line and not line.startswith('#'):
        k, ko, en = line.split('\t'); strings[k] = {'ko': ko, 'en': en}
checked = 0
for p, root in pages.items():
    for e in root.iter():
        k = e.get('data-s')
        if not k: continue
        want = re.escape(strings[k][root.get('lang')]).replace('%u', r'\d+').replace(r'\ %s', '( .+)?').replace('%s', '.+')
        got = ''.join(e.itertext())
        checked += 1
        if not re.fullmatch(want, got): bad.append(f'{p}: {k} 문구가 계약과 다름: {got}')
    demo = [e for e in root.iter() if e.get('id') == 'demo-app']
    for e in demo:
        for a, k in (('data-title2', 'L2_TITLE'), ('data-title3', 'L3_TITLE'), ('data-why', 'WHY_FMT')):
            if e.get(a) != strings[k][root.get('lang')].replace('%u', '{n}'): bad.append(f'{p}: {a} 문구가 계약과 다름')
# 안내에 실은 QR 글의 확인값(CRC-16/CCITT-FALSE)
for p, root in pages.items():
    for e in root.iter('pre'):
        head, _, tail = e.text.partition(' C:'); c = 0xFFFF
        for b in head.encode():
            c ^= b << 8
            for _ in range(8): c = ((c << 1) ^ 0x1021 if c & 0x8000 else c << 1) & 0xFFFF
        if f'{c:04X}' != tail[:4]: bad.append(f'{p}: QR 글 확인값이 {c:04X} 여야 함')

# 한국어판과 영어판은 같은 화면을 갖는다
for p in pages:
    rel = os.path.relpath(p, SITE)
    if not rel.startswith('en/') and rel != '404.html' and not os.path.isfile(f'{SITE}/en/{rel}'): bad.append(f'영어판 없음: {rel}')

print('\n'.join(bad) or f'HTML {len(pages)}쪽, 링크 {links}개, 계약 문구 {checked}곳 이상 없음')
sys.exit(bool(bad) or len(pages) < 9)
PY

node - <<'JS' || { echo "시연 점수 시험 실패"; exit 1; }
'use strict';
const assert = require('assert'), fs = require('fs'), path = require('path');
const SITE = path.resolve(process.env.SITE), S = require(SITE + '/assets/score.js');
let n = 0;
const fam = (i, f, want, q) => { n++; assert.strictEqual(S.score(f, q).fam[i - 1], want, `F${i} ${JSON.stringify(f)}`); };
const level = (f, total, strong, want, q) => { n++; const v = S.score(f, q); assert.deepStrictEqual([v.total, v.strong, v.level], [total, strong, want], JSON.stringify(f)); };

// 가족별 경계(C2b 표의 모든 칸과 바로 아래 값)
[[0, 0], [1, 15], [2, 15], [3, 35], [7, 35], [8, 50]].forEach(([x, w]) => fam(1, { mm_60: x }, w));
fam(1, { mm_600: 4 }, 0); fam(1, { mm_600: 5 }, 40);
[[2, 0], [3, 30], [9, 30], [10, 60]].forEach(([x, w]) => fam(1, { mm_d24: x }, w));
[[2, 0], [3, 30], [7, 30], [8, 45]].forEach(([x, w]) => fam(1, { hient_low_60: x }, w));
fam(1, { tail_bad_60: 4 }, 0); fam(1, { tail_bad_60: 5 }, 25);
fam(1, { mm_60: 99, mm_600: 99, mm_d24: 99, hient_low_60: 99, tail_bad_60: 99 }, 60);
[[0, 0], [1, 45], [2, 55]].forEach(([x, w]) => fam(2, { canary_hit_600: x }, w));
fam(2, { canary_del_600: 1 }, 10); fam(2, { canary_hit_600: 1, canary_del_600: 3 }, 55); fam(2, { canary_hit_600: 2, canary_del_600: 1 }, 55);
fam(3, { note_max_60: 69 }, 0); fam(3, { note_max_60: 70 }, 30); fam(3, { note_dirs_600: 2 }, 0); fam(3, { note_dirs_600: 3 }, 25); fam(3, { note_max_60: 70, note_dirs_600: 3 }, 50);
['dblext_60', 'newext_top_60'].forEach(k => [[4, 0], [5, 25], [19, 25], [20, 40]].forEach(([x, w]) => fam(4, { [k]: x, preexist_60: 5 }, w)));
fam(4, { newext_top_60: 99, dblext_60: 99, preexist_60: 4 }, 0);
['ren_doc2unk_60', 'cdpair_60'].forEach(k => [[4, 0], [5, 30], [99, 30]].forEach(([x, w]) => fam(4, { [k]: x }, w)));
fam(5, { inhibit_600: 1 }, 40);
const wide = { mod_doc_60: 30, dirs_60: 3, preexist_permille_60: 500 };
fam(6, wide, 20); fam(6, { ...wide, mod_doc_60: 29 }, 0); fam(6, { ...wide, dirs_60: 2 }, 0); fam(6, { ...wide, preexist_permille_60: 499 }, 0);
fam(6, { overflow_60: 1, preexist_60: 10 }, 10); fam(6, { overflow_60: 1, preexist_60: 9 }, 0);
fam(6, { ...wide, ack_age_s: 1799 }, 0); fam(6, { ...wide, ack_age_s: 1800 }, 20);
const susp = { susp_loc: 4, susp_age_s: 599, susp_wr_kbps: 256 };
fam(7, susp, 15); fam(7, { ...susp, susp_loc: 3 }, 0); fam(7, { ...susp, susp_age_s: 600 }, 0); fam(7, { ...susp, susp_wr_kbps: 255 }, 0);
fam(7, { script_host_60: 1, mod_doc_60: 30 }, 0); fam(7, { script_host_60: 1, mod_doc_60: 30, tail_bad_60: 5 }, 10);   // 5판: 주요 흔적이 있을 때만
fam(7, { script_host_60: 1, mod_doc_60: 30, mm_60: 1 }, 0); fam(7, { script_host_60: 1, mod_doc_60: 29, tail_bad_60: 5 }, 0);
fam(8, { llm_ind_600: 9 }, 5);
[[-1, 0], [0, 10], [90851, 10], [90852, 20], [192966, 20], [192967, 30]].forEach(([q, w]) => fam(9, {}, w, q));
fam(9, {}, 0); fam(9, { ack_age_s: 0 }, 0, 192967);

// 단계 경계
level({}, 0, 0, 0);
level({ mm_60: 1 }, 15, 0, 0);
level({ tail_bad_60: 5 }, 25, 1, 1);                                              // 25점은 주요 흔적 하나
level({ tamper_600: 1 }, 0, 0, 1);
level({ mm_60: 8, llm_ind_600: 1 }, 55, 1, 1);                                    // 60 바로 아래
level({ mm_d24: 10 }, 60, 1, 2);
level({ canary_hit_600: 2, inhibit_600: 1 }, 95, 2, 2);                           // 100 바로 아래
level({ mm_d24: 10, inhibit_600: 1 }, 100, 2, 3);
level({ mm_d24: 10, ...wide, ...susp, llm_ind_600: 1 }, 100, 1, 2);               // 100점이어도 주요 흔적이 하나면 경고
level({ ...wide }, 50, 0, 1, 192967);                                             // 거드는 흔적만으로는 주의까지
level({ ...wide, ...susp, llm_ind_600: 1 }, 70, 0, 1, 192967);
level({ ...wide, script_host_60: 1 }, 20, 0, 0);                                  // 실제 Windows 의 잘못된 작은 창 질문: 스크립트 10점이 빠진다
level({ mm_60: 8, script_host_60: 1, mod_doc_60: 30 }, 60, 1, 2);                 // 주요 흔적이 있으면 그대로 경고

// 단계 유지
let t = S.tracker();
assert.strictEqual(t(0, { level: 2 }), 2); assert.strictEqual(t(599999, { level: 0 }), 2); assert.strictEqual(t(600000, { level: 0 }), 0);
t = S.tracker(); t(0, { level: 3 }); assert.strictEqual(t(9e8, { level: 0 }), 3); n += 4;

// 사건 → 특징(C2): 창의 끝, 새 파일과 삭제의 짝, 협박 글 폴더 수
const f = (ev, now) => S.features(ev, now);
const m = (at, more) => ({ t: at, kind: 'MODIFY', dir: 0, name: 'a', doc: 1, pre: 1, bad: 1, ...more });
assert.strictEqual(f([m(0)], 59999).mm_60, 1); assert.strictEqual(f([m(0)], 60000).mm_60, 0);
assert.strictEqual(f([m(0)], 599999).mm_600, 1); assert.strictEqual(f([m(0)], 600000).mm_600, 0);
assert.strictEqual(f([m(0)], 86399999).mm_d24, 1); assert.strictEqual(f([m(0)], 86400000).mm_d24, 0);
assert.strictEqual(f([m(0, { kind: 'DELETE' })], 0).mm_60, 0);
assert.strictEqual(f([m(0), m(0, { pre: 0 })], 0).preexist_permille_60, 500);
const pair = [{ t: 0, kind: 'CREATE', dir: 1, name: 'a.txt.enc', stem: 'a.txt', unk: 'enc', dbl: 1 }, { t: 5, kind: 'DELETE', dir: 1, name: 'a.txt', doc: 1 }];
assert.strictEqual(f(pair, 5).cdpair_60, 1); assert.strictEqual(f([pair[0], { ...pair[1], dir: 2 }], 5).cdpair_60, 0);
assert.strictEqual(f([0, 1, 1, 2].map(dir => ({ t: 0, kind: 'CREATE', dir, name: 'n', note: 90 })), 0).note_dirs_600, 3);
assert.strictEqual(f([{ t: 0, kind: 'ACK' }], 5000).ack_age_s, 5);
assert.strictEqual(f([m(0, { canary: 1 })], 0).canary_hit_600, 0); assert.strictEqual(f([m(0, { canary: 1, canaryBad: 1 })], 0).canary_hit_600, 1); n += 14;

// 시연 장면: 모든 파일을 한 번씩 지나고, 화면의 표가 실제 계산과 같다
assert.strictEqual(new Set(S.order()).size, S.FILES); n++;
for (const file of ['index.html', 'en/index.html']) {
  const rows = [...fs.readFileSync(path.join(SITE, file), 'utf8').matchAll(/<tr data-scene="(\w+)" data-bait="([01])">(.*?)<\/tr>/g)];
  assert.strictEqual(rows.length, Object.keys(S.STEP).length * 2);
  for (const [, scene, bait, cells] of rows) {
    const shown = [...cells.matchAll(/data-at="(\d+)">([^<]*)</g)].map(c => [+c[1], +(c[2].match(/\d+/) || [0])[0]]);
    const at = S.rehearse(scene, bait === '1').at.slice(1);
    assert.deepStrictEqual(shown, at.map(x => [x, x]), file + ' ' + scene + bait); n++;
    if (S.isNormal(scene)) assert.deepStrictEqual(at, [0, 0, 0]);
  }
}
console.log('시연 점수 시험 ' + n + '개 통과');
JS
echo "S-01 통과"
