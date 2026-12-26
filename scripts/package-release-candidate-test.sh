#!/usr/bin/env bash
# Isolated developer test; fixture keys are never real signing material.
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "$0")/.."
GO_BIN=${GO_BIN:-go}
export GOTOOLCHAIN=local GOPROXY=off GOWORK=off
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
"$GO_BIN" build -mod=vendor -buildvcs=false -o "$TMP/keytool" ./cmd/onyx-updater
"$TMP/keytool" keygen --public "$TMP/release.pub" --private "$TMP/release.key"
if bash scripts/package-release-candidate.sh --output "$TMP/stable" --private-key "$TMP/release.key" --sequence 1 --version 4.0.0 >/dev/null 2>&1; then
    echo 'Stable candidate packaging accepted' >&2; exit 1
fi
bash scripts/package-release-candidate.sh --output "$TMP/candidate" --private-key "$TMP/release.key" --sequence 1
"$TMP/candidate/files/bin/onyx-updater" plan --root "$TMP/empty" --package "$TMP/candidate" --public-key "$TMP/release.pub" > "$TMP/plan.log"
grep -q '"to": "4.0.0-candidate"' "$TMP/plan.log"
while IFS= read -r -d '' p; do
    cmp -- "$p" "$TMP/candidate/files/licenses/$p"
done < <(find vendor -type f \( -iname 'LICENSE*' -o -iname 'PATENTS*' -o -iname 'NOTICE*' -o -iname 'COPYING*' \) -print0)
test ! -e "$TMP/candidate/release.key"
test -x "$TMP/candidate/files/bin/onyx-web-relay"
if [[ -n ${ONYX_EXPECTED_NATIVE_RELAY_SHA256:-} ]]; then
    printf '%s  %s\n' "$ONYX_EXPECTED_NATIVE_RELAY_SHA256" "$TMP/candidate/files/bin/onyx-web-relay" | sha256sum -c
fi

grep -Eq '"path"[[:space:]]*:[[:space:]]*"bin/onyx-web-relay"' "$TMP/candidate/manifest.json"
test -z "$(find "$TMP/candidate/files" -iname 'tproxy-server*' -print -quit)"
for font in dashboard-sans-normal.woff2 dashboard-sans-semibold.woff2; do
    cmp -- "font-component/$font" "$TMP/candidate/files/assets/ui-fonts/$font"
    grep -Eq '"path"[[:space:]]*:[[:space:]]*"assets/ui-fonts/'"$font"'"' "$TMP/candidate/manifest.json"
done

for notice in URW-COPYING.txt URW-LICENSE.txt OFL-Manrope-4.504.txt OFL-JetBrainsMono-2.211.txt dashboard-sans-LICENSE.txt LICENSE.flag-icons; do
    cmp -- "docs/licenses/ui/$notice" "$TMP/candidate/files/licenses/ui/$notice"
done
cmp -- "$("$GO_BIN" env GOROOT)/LICENSE" "$TMP/candidate/files/licenses/go/LICENSE"
ONYX_NATIVE_WEB_RELAY_BUILD="$TMP/candidate/files" "$GO_BIN" test -mod=vendor -count=1 -run '^TestRealNativeWebRelayArtifact$' ./internal/migrate


mkdir -p "$TMP/fixture/etc" "$TMP/fixture/usr/lib"
printf 'ID=ubuntu\nVERSION_ID="22.04"\n' > "$TMP/fixture/usr/lib/os-release"
ln -s ../usr/lib/os-release "$TMP/fixture/etc/os-release"
if bash "$TMP/candidate/scripts/install.sh" --legacy-prefix "$TMP/fixture" > "$TMP/untrusted.log" 2>&1; then echo 'Embedded updater executed without independent digest' >&2; exit 1;fi
grep -q 'updater-sha256' "$TMP/untrusted.log"
digest="$(sha256sum "$TMP/candidate/files/bin/onyx-updater")"
bash "$TMP/candidate/scripts/install.sh" --legacy-prefix "$TMP/fixture" --updater-sha256 "${digest%% *}" > "$TMP/preflight.log"
grep -q '"production_allowed": false' "$TMP/preflight.log"
if "$TMP/candidate/files/bin/onyx-updater" install-fresh --package "$TMP/candidate" >/dev/null 2>&1; then echo 'Production fresh gate unexpectedly open' >&2; exit 1;fi
printf 'PASS: signed candidate, exact vendor notices, independent updater bootstrap gate, no stable release or live installation.\n'
