#!/usr/bin/env bash
# Opt-in local integration test using independently acquired actual release
# assets, outside the source tree. No systemd, host mutations, or production
# qualification. It tests content verification and atomic artifact activation.
set -Eeuo pipefail
umask 077
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ $# == 1 && $1 == /* && -d $1 ]] || { echo 'Usage: install-real-bundle-fixture-test.sh /absolute/verified-assets-build-directory' >&2; exit 2; }
ASSETS=$(realpath -e -- "$1")
UPDATER="$ASSETS/bin/onyx-updater"
[[ -f $UPDATER && -x $UPDATER && ! -L $UPDATER ]] || { echo 'Use a trusted locally built updater.' >&2; exit 2; }
TMP=$(mktemp -d /tmp/onyx-full-asset-qa.XXXXXX)
trap 'rm -rf -- "$TMP"' EXIT
ROOT="$TMP/install"; mkdir -m700 "$ROOT"; touch "$ROOT/.onyx-fixture"
"$UPDATER" keygen --public "$TMP/lab.pub" --private "$TMP/lab.key"
mkdir -p "$TMP/p1/files/bin" "$TMP/p1/files/assets/mtproxy" "$TMP/p1/files/assets/ui-fonts"
for f in onyx-panel onyx-updater onyx-helper onyx-web-relay; do cp -p -- "$ASSETS/bin/$f" "$TMP/p1/files/bin/$f"; done
for f in ui-fonts/dashboard-sans-normal.woff2 ui-fonts/dashboard-sans-semibold.woff2 caddy_2.11.4_linux_amd64.tar.gz mtproto-proxy-linux-amd64 mtproxy/proxy-secret mtproxy/proxy-multi.conf Xray-linux-64.zip OpenFlux-linux-amd64 amneziawg-go-linux-amd64 awg-linux-amd64 awg-quick-linux-amd64 sing-box-stats-linux-amd64; do cp -p -- "$ASSETS/assets/$f" "$TMP/p1/files/assets/$f"; done
cp -- "$HERE/../LICENSE" "$TMP/p1/files/LICENSE"; chmod 644 "$TMP/p1/files/LICENSE"
sign() { "$UPDATER" sign --directory "$TMP/p$1/files" --version "4.0.$(($1-1))-lab" --sequence "$1" --private "$TMP/lab.key" --manifest "$TMP/p$1/manifest.json" --signature "$TMP/p$1/manifest.sig" --service bin/onyx-panel=onyx-panel; }
common=(--updater "$UPDATER" --release-root "$ROOT" --public-key "$TMP/lab.pub")
sign 1
bash "$HERE/install.sh" --fixture "${common[@]}" --package "$TMP/p1" > "$TMP/install.log"
old=$(readlink "$ROOT/current")
test -x "$ROOT/current/bin/onyx-panel"
cmp "$ROOT/current/bin/onyx-panel" "$TMP/p1/files/bin/onyx-panel"
cmp "$ROOT/current/bin/onyx-web-relay" "$TMP/p1/files/bin/onyx-web-relay"
cmp "$ROOT/current/assets/Xray-linux-64.zip" "$TMP/p1/files/assets/Xray-linux-64.zip"
echo 'PASS actual signed artifact fixture installation'
mkdir -p "$TMP/p2/files/docs"; cp -pr -- "$TMP/p1/files/." "$TMP/p2/files/"
printf 'Lab update 2, no production changes.\n' > "$TMP/p2/files/docs/lab-note.txt"; chmod 644 "$TMP/p2/files/docs/lab-note.txt"
sign 2
find "$TMP/p2/files" -type f ! -path '*/docs/lab-note.txt' -delete
bash "$HERE/install.sh" --fixture "${common[@]}" --package "$TMP/p2" > "$TMP/update.log"
newer=$(readlink "$ROOT/current"); test "$old" != "$newer"
cmp "$ROOT/current/bin/onyx-panel" "$TMP/p1/files/bin/onyx-panel"
cmp "$ROOT/current/bin/onyx-web-relay" "$TMP/p1/files/bin/onyx-web-relay"
cmp "$ROOT/current/assets/Xray-linux-64.zip" "$TMP/p1/files/assets/Xray-linux-64.zip"
grep -q 'Lab update 2' "$ROOT/current/docs/lab-note.txt"
echo 'PASS actual signed artifact changed-only fixture update'
mkdir -p "$TMP/p3/files/docs"; cp -pr -- "$TMP/p1/files/." "$TMP/p3/files/"
printf 'Lab signed update 3.\n' > "$TMP/p3/files/docs/lab-note.txt"; chmod 644 "$TMP/p3/files/docs/lab-note.txt"
sign 3
find "$TMP/p3/files" -type f ! -path '*/docs/lab-note.txt' -delete
printf 'tampered update 3\n' > "$TMP/p3/files/docs/lab-note.txt"
if bash "$HERE/install.sh" --fixture "${common[@]}" --package "$TMP/p3" > "$TMP/tampered.log" 2>&1; then echo 'Tampered update accepted' >&2; exit 1; fi
test "$(readlink "$ROOT/current")" = "$newer"; grep -q 'Lab update 2' "$ROOT/current/docs/lab-note.txt"
echo 'PASS tampered update refused; active release preserved'
"$UPDATER" plan --root "$ROOT" --package "$TMP/p2" --public-key "$TMP/lab.pub" > "$TMP/noop.log"
grep -q '"noop": true' "$TMP/noop.log"
echo 'PASS no-op replay; no host services changed'
