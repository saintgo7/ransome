#!/bin/bash
# release.sh <판 번호> <비밀 열쇠 파일> <출력 폴더> : 커밋된 내용만으로 내려받을 파일을 모두 만든다.
# 에이전트(USB 압축 파일, CD 이미지), 콘솔(Windows), 확인값, site/data/release.json. 모의기는 어디에도 넣지 않는다.
set -euo pipefail
cd "$(dirname "$0")/.."
N=$1; KEY=$(realpath "$2"); mkdir -p "$3"; OUT=$(realpath "$3"); C=$(git rev-parse --short HEAD)
[ -z "$(git status --porcelain -- . ':!site/data')" ] || { echo "커밋하지 않은 변경이 있음"; exit 1; }
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct); export SOURCE_DATE_EPOCH CARGO_NET_OFFLINE=true
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
rm -f "$OUT"/ransome-* "$OUT/SHA256SUMS.txt"
# 열쇠 종류는 비밀 열쇠의 공개 열쇠가 contracts/pubkeys.txt 의 어느 줄과 같은지로 정한다. 세 곳(pubkeys.txt, pubkey.h, 콘솔 bundle.rs)이 같아야 한다
PUB=$(openssl pkey -in "$KEY" -pubout -outform DER | tail -c 32 | xxd -p -c 32)
KIND=$(awk -v p="$PUB" '$2 == p {print $1}' contracts/pubkeys.txt); [ -n "$KIND" ] || { echo "열쇠가 contracts/pubkeys.txt 에 없음"; exit 1; }
python3 - <<'PY'
import pathlib, re
keys = dict(l.split() for l in pathlib.Path("contracts/pubkeys.txt").read_text().splitlines() if l.strip())
h = pathlib.Path("contracts/pubkey.h").read_text(); r = pathlib.Path("console/server/src/bundle.rs").read_text()
for k in ("DEV", "REL"):
    c = "".join(x[2:] for x in re.findall(r"0x[0-9a-f]{2}", re.search(r"RG_PUBKEY_" + k + r"\[32\] = \{([^}]*)\}", h).group(1))) or "0" * 64
    m = re.search(k + r"_PUBKEY: \[u8; 32\] = \[([^\]]*)\]", r).group(1)
    rs = "".join(x[2:] for x in re.findall(r"0x[0-9a-f]{2}", m)) or "0" * 64
    assert keys[k] == c == rs, f"{k} 공개 열쇠가 세 곳에서 다름"
PY

bash tools/mk/agent.sh "$T/rgagent.exe" --core detect --ui real --with sense,lan,svc,check
python3 tools/win-audit.py "$T/rgagent.exe"
timeout 60 wine "$T/rgagent.exe" --selftest --log-stdout 2>/dev/null | grep -q "RG SELFTEST ok" || { echo "자체 시험 실패"; exit 1; }
python3 tools/notices.py agent "$T/agent.txt" >/dev/null; cmp "$T/agent.txt" third_party/NOTICE-agent.txt
python3 tools/notices.py console "$T/console.txt" >/dev/null; cmp "$T/console.txt" third_party/NOTICE-console.txt
python3 tools/pack.py build "$T/rgagent.exe" "$T/pack" --version "$N" --key "$KEY" --kind "$KIND" --guide console/web/dist/guide.html
cp "$T/pack/ransome-usb-$N.zip" "$T/pack/ransome-$N.iso" "$OUT/"
python3 tools/pack.py verify "$OUT/ransome-usb-$N.zip"
unzip -p "$OUT/ransome-usb-$N.zip" RANSOME/MANIFEST.txt | head -1 | grep -q "key $KIND" || { echo "꾸러미 열쇠가 $KIND 가 아님"; exit 1; }

TG=${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/rgtarget}
(cd console/server && CARGO_TARGET_DIR=$TG RUSTFLAGS="--remap-path-prefix=$HOME=. -C target-feature=+crt-static" cargo build -q --offline --release --target x86_64-pc-windows-gnu)
python3 - "$T" "$TG/x86_64-pc-windows-gnu/release/rg-console.exe" "$OUT" "$N" "$C" "$KIND" <<'PY'
import datetime, hashlib, json, os, pathlib, sys, zipfile
t, exe, out, n, commit, kind = sys.argv[1:]
out = pathlib.Path(out); when = datetime.datetime.fromtimestamp(int(os.environ["SOURCE_DATE_EPOCH"]), datetime.timezone.utc)
bom = lambda p: b"\xef\xbb\xbf" + pathlib.Path(p).read_text(encoding="utf-8").replace("\n", "\r\n").encode()
with zipfile.ZipFile(out / f"ransome-console-{n}-win64.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for name, data in (("rg-console.exe", pathlib.Path(exe).read_bytes()), ("README.txt", bom("rgpackaging/templates/console-README.txt")), ("LICENSES.txt", b"\xef\xbb\xbf" + (pathlib.Path("LICENSE.md").read_text(encoding="utf-8") + "\n" + "=" * 72 + "\n\n" + pathlib.Path("third_party/NOTICE-console.txt").read_text(encoding="utf-8")).replace("\n", "\r\n").encode())):
        i = zipfile.ZipInfo("ransome-console/" + name, when.timetuple()[:6]); i.compress_type = zipfile.ZIP_DEFLATED; i.external_attr = 0o644 << 16
        z.writestr(i, data)
what = {f"ransome-usb-{n}.zip": ("PC 에 설치하거나 USB 에서 바로 실행", "Install on a PC or run from USB"),
        f"ransome-{n}.iso": ("CD·DVD 로 굽는 이미지. 내용은 위와 같음", "Image for CD or DVD, same content"),
        f"ransome-console-{n}-win64.zip": ("사내망 콘솔. 64비트 Windows", "Network console for 64-bit Windows")}
files = []
for name, (ko, en) in what.items():
    b = (out / name).read_bytes()
    if b"ransim" in b or b".rg-sandbox" in b: sys.exit(f"{name}: 모의기 흔적")
    files.append({"name": name, "size": f"{len(b) / 1048576:.1f} MB", "sha256": hashlib.sha256(b).hexdigest(), "note": {"ko": ko, "en": en}})
(out / "SHA256SUMS.txt").write_text("".join(f"{f['sha256']}  {f['name']}\n" for f in files))
pathlib.Path("site/data/release.json").write_text(json.dumps({"version": {"ko": f"시험 {n}", "en": f"{n} (test)"}, "date": when.astimezone(datetime.timezone(datetime.timedelta(hours=9))).date().isoformat(), "commit": commit,
    "notes": {"ko": "시험판입니다. 실제 Windows PC 에서는 아직 검증하지 않았습니다. 일하는 PC 에 넣기 전에 다른 PC 에서 먼저 써 보세요. " + ("배포용 열쇠로 서명했습니다." if kind == "REL" else "개발용 열쇠로 서명했습니다."),
              "en": "Test version, not yet verified on real Windows PCs. Try it on a spare PC before a working one. " + ("Signed with the release key." if kind == "REL" else "Signed with the development key.")},
    "files": files}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
(cd "$OUT" && sha256sum -c SHA256SUMS.txt && ls -l)
