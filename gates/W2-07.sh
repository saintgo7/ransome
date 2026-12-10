#!/bin/bash
# 콘솔 화면과 휴대폰 안내: 형 검사, 빌드 재현, 금지 문구·코드, 계약 문구, QR 글 해석, 실제 브라우저 검사
cd "$(dirname "$0")/.." || exit 1
WEB=console/web
fail() { echo "실패: $*"; exit 1; }
for f in "$WEB"/node_modules/.bin/tsc "$WEB"/node_modules/esbuild "$WEB"/node_modules/jsqr "$WEB"/dist/guide.html third_party/qrcodegen/qrcodegen.c; do [ -e "$f" ] || fail "$f 가 없음"; done
command -v cc >/dev/null || fail "cc 가 없음(시험 QR 을 만들 수 없음)"

# 1. 형 검사
"$WEB"/node_modules/.bin/tsc --noEmit -p "$WEB" || fail "tsc"

# 2. 올라간 dist 가 빌드 결과와 바이트까지 같은가
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
node "$WEB"/build.mjs "$T/dist" || fail "빌드"
diff -r "$T/dist" "$WEB"/dist || fail "dist 가 지금 소스의 빌드 결과와 다름(node build.mjs 필요)"

# 3. 외부 주소, 위험한 코드, 절대 주소
NS=http://www.w3.org/2000/svg
grep -rohE '(https?|wss?|ftp)://[^"'"'"' `)]*' "$WEB"/dist | grep -vxF "$NS" && fail "dist 에 외부 주소"
grep -rnE 'innerHTML|outerHTML|insertAdjacentHTML|document\.write|createContextualFragment|DOMParser|srcdoc|\beval *\(|new Function|\.cssText' "$WEB"/src && fail "src 에 쓰면 안 되는 코드"
grep -rnE '\sstyle *= *["'"'"']|\son[a-z]+ *= *["'"'"']' "$WEB"/src --include='*.html' && fail "인라인 style 또는 on*"
grep -rnE '(fetch|EventSource|href|src)[(=: ]+["'"'"'`]/' "$WEB"/src && fail "절대 주소(앞부분 주소 아래에서 깨짐)"
[ "$(grep -c '<script>' "$WEB"/dist/guide.html)" = 1 ] || fail "guide.html 의 script 는 하나여야 함"

# 4. 문구: 금지 표현, 특정 이름, 작성 도구 흔적, 계약 원본과 같은가
WEB=$WEB python3 - <<'PY' || fail "문구"
import os, re, sys
web = os.environ['WEB']; bad = []
files = [os.path.join(d, n) for top in ('src', 'dev') for d, _, ns in os.walk(f'{web}/{top}') for n in ns] + [f'{web}/build.mjs', 'gates/W2-07.sh']
read = lambda p: open(p, encoding='utf-8').read()
WORDS = re.compile('|'.join(['차' + '단', r'100\s*%', '완' + '벽', r'모든\s*랜섬웨어', r'\b(?:all|every|any) ransomware', r'\bguarantee', r'\bperfect', 'wanna' + 'cry', 'lock' + 'bit', 'ry' + 'uk', 'con' + 'ti ', 'prompt' + 'lock', r'AI\s*(?:가|로)\s*만든\s*랜섬']), re.I)
TOOL = re.compile('|'.join(['clau' + 'de', 'anthro' + 'pic', 'open' + 'ai', 'chat' + 'gpt', 'co' + 'dex', 'co' + 'pilot', 'gem' + 'ini', 'generated' + ' (?:by|with)', 'co-authored' + '-by']), re.I)
for p in files:
    s = read(p)
    if '/src/' in p:
        body = re.sub(r'/\*.*?\*/|:\s*[^;{}]*;', '', s, flags=re.S) if p.endswith('.css') else s
        bad += [f'{p}: 금지 문구 {m.group(0)!r}' for m in WORDS.finditer(body)]
    bad += [f'{p}: 도구 이름 {m.group(0)!r}' for m in TOOL.finditer(s)]
strings = {}
for line in read('contracts/strings.tsv').splitlines():
    if line and not line.startswith('#'):
        k, ko, en = line.split('\t'); strings[k] = {'ko': ko, 'en': en}
n = 0
for tag, lang, key, text in re.findall(r'<(\w+)[^>]* lang="(ko|en)" data-s="(\w+)">([^<]*)</', read(f'{web}/src/guide/guide.html')):
    want = re.escape(strings[key][lang]).replace(r'\ %s', '( .+)?').replace('%s', '.+')
    n += 1
    if not re.fullmatch(want, text): bad.append(f'guide.html: {key}({lang}) 문구가 계약과 다름: {text}')
if n < 14: bad.append(f'guide.html: 계약 문구가 {n}곳뿐')
print('\n'.join(bad) or f'문구 이상 없음(계약 문구 {n}곳)')
sys.exit(bool(bad))
PY

# 5. RGQ1 해석과 확인값
node --input-type=module - <<JS || fail "QR 글 해석"
import assert from 'node:assert/strict';
import { crc16, famDigits, parseRgq1, phoneIn } from '$PWD/$WEB/src/core/rgq1.ts';
const u = (s) => new TextEncoder().encode(s);
assert.equal(crc16(u('123456789')), 0x29b1);
const ok = 'RG1 L3 2026-12-10 09:41 시연-PC\nF:12 N:10 ID:7C3A91E2 C:C8F5\n1 지금 멈추기 누르기(안 되면 전원 10초)\n2 랜선/외장하드/USB 뽑기\n3 다시 켜지 말고 담당자에게 전화\n이 컴퓨터를 관리하는 분\n';
const q = parseRgq1(ok);
assert.deepEqual([q.level, q.time, q.host, q.fam, q.files, q.id, q.crcOk, q.actions.length, q.contact], [3, '2026-12-10 09:41', '시연-PC', [1, 2], 10, '7C3A91E2', true, 3, '이 컴퓨터를 관리하는 분']);
for (const s of [ok.replace('N:10', 'N:11'), ok.replace('L3', 'L2'), ok.replace('시연-PC', '시연-PD'), ok.replace('C8F5', 'C8F6')]) assert.equal(parseRgq1(s).crcOk, false, s);
const head = 'RG1 L1 2026-01-02 03:04 회계 PC 3\nF:0 N:0 ID:0000000A';
const sp = parseRgq1(head + ' C:' + crc16(u(head)).toString(16).toUpperCase().padStart(4, '0'));
assert.deepEqual([sp.host, sp.fam, sp.crcOk, sp.contact], ['회계 PC 3', [], true, '']);
for (const s of ['', 'RG1', 'WIFI:S:a;;', 'RG1 L4 2026-12-10 09:41 a\nF:1 N:1 ID:7C3A91E2 C:0000', ok.replace('ID:7C3A91E2', 'ID:7C3A91E')]) assert.equal(parseRgq1(s), null, s);
assert.deepEqual(famDigits('9021'), [1, 2, 9]);
assert.equal(phoneIn('김담당 061-000-0000').tel, '0610000000');
assert.equal(phoneIn('+82 10-0000-0000').tel, '+821000000000');
assert.equal(phoneIn('1588-0000').tel, '15880000');
assert.equal(phoneIn('118').tel, '118');
for (const s of ['전산실', '내선 1234', '2026-12-10', '*#06#', '']) assert.equal(phoneIn(s), null, s);
console.log('QR 글 해석 시험 통과');
JS

# 6. 실제 브라우저(1280, 390)
timeout 900 node "$WEB"/dev/check.mjs || fail "화면 검사"
echo "W2-07 통과"
