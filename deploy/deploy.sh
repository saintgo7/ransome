#!/bin/bash
# deploy.sh <서버 ssh 이름> : 사이트를 새 판으로 올리고 한 번에 바꾼다. 실패하면 이전 판으로 되돌린다.
# 처음 한 번은 서버의 /srv/ransome/cf 에 터널 설정(config.yml)과 자격 파일이 있어야 한다.
set -eu
cd "$(dirname "$0")/.."
H=$1; V=$(git rev-parse --short HEAD); D=/srv/ransome; U=${RANSOME_URL:-https://ransome.abada.kr}; OLDU=https://ransome.abada.co.kr
[ -z "$(git status --porcelain site deploy)" ] || { echo "커밋하지 않은 변경이 있음"; exit 1; }
bash gates/S-01.sh > /dev/null || { echo "사이트 검사 실패"; exit 1; }
S=$(mktemp -d); trap 'rm -rf "$S"' EXIT
cp -r site "$S/site"; printf '%s\n' "$V" > "$S/site/version.txt"
# RANSOME_RELEASE=<내려받을 파일 폴더>: release.json 에 적힌 파일만, 확인값이 맞을 때만 올린다
python3 - "${RANSOME_RELEASE:?내려받을 파일 폴더를 정해야 함}" "$S/site/download" <<'PY'
import hashlib, json, pathlib, shutil, sys
src, dst = map(pathlib.Path, sys.argv[1:])
files = json.loads(pathlib.Path("site/data/release.json").read_text(encoding="utf-8"))["files"] or sys.exit("release.json 이 비어 있음. tools/release.sh 를 먼저 돌린다")
for f in files:
    if hashlib.sha256((src / f["name"]).read_bytes()).hexdigest() != f["sha256"]: sys.exit(f"확인값이 다름: {f['name']}")
    shutil.copyfile(src / f["name"], dst / f["name"])
(dst / "SHA256SUMS.txt").write_text("".join(f"{f['sha256']}  {f['name']}\n" for f in files))
PY
# 컨테이너에 파일로 물린 설정이라 같은 파일에 덮어쓴다(바꿔치기하면 컨테이너는 옛 파일을 본다)
rsync -a --inplace deploy/compose.yml deploy/nginx.conf deploy/console_proxy.conf "$H:$D/"
# RANSOME_CONSOLE=<리눅스용 rg-console>: 콘솔 시연판도 바꾼다
[ -f "${RANSOME_CONSOLE:-}" ] && ssh "$H" "mkdir -p $D/console" && rsync -a --chmod=F755 "$RANSOME_CONSOLE" "$H:$D/console/rg-console" && ssh "$H" "cd $D && sudo -n docker compose up -d --quiet-pull --force-recreate console" 2>&1 | tail -2
rsync -a --delete "$S/site/" "$H:$D/web/releases/$V/"
OLD=$(ssh "$H" "readlink $D/web/current || true")
back() { echo "$1 → 이전 판($OLD)으로 되돌림"; [ -n "$OLD" ] && ssh "$H" "cd $D && ln -sfn $OLD web/current.new && mv -T web/current.new web/current"; exit 1; }
# nginx 설정이 틀리면 다시 읽지 않고 멈춘다(설정 파일은 이미 올라갔으므로 고쳐서 다시 올린다)
ssh "$H" "cd $D && chmod -R a+rX web && ln -sfn releases/$V web/current.new && mv -T web/current.new web/current && sudo -n docker compose up -d --quiet-pull && sudo -n docker compose exec -T web nginx -t -q && sudo -n docker compose exec -T web nginx -s reload" > "$S/up.log" 2>&1 || { tail -5 "$S/up.log"; back "설정 적용 실패(nginx.conf 를 고쳐 다시 올릴 것)"; }
tail -5 "$S/up.log"
for _ in $(seq 30); do [ "$(curl -s -m 10 "$U/version.txt" || true)" = "$V" ] && { echo "올림: $U 판 $V"; curl -s --compressed -H 'Accept: text/html' -A 'Mozilla/5.0 Chrome/130' "$U/" | cmp -s - site/index.html || { echo "공개된 첫 화면이 원본과 다름(앞단이 무언가를 끼워 넣음)"; exit 1; }; ssh "$H" "cd $D/web/releases && ls -1t | tail -n +6 | xargs -r rm -rf --"; [ -n "${RANSOME_URL:-}" ] || [ "$(curl -s -o /dev/null -m 10 -w '%{http_code} %{redirect_url}' "$OLDU/guide/")" = "301 $U/guide/" ] || { echo "옛 주소($OLDU)가 새 주소로 넘기지 않음"; exit 1; }; exit 0; }; sleep 2; done
back "새 판이 보이지 않음"
