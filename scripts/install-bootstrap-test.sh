#!/usr/bin/env bash
# Real entry point tests using the immutable verified 4.0.0 release source ZIP and a local Go compiler.
# No root, services, production mutation or network is required.
set -Eeuo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
[[ $# == 1 && $1 == /* && -f $1 ]] || { echo 'Usage: install-bootstrap-test.sh /absolute/Onyx-Panel-4.0.0-Updated-Source.zip' >&2; exit 2; }
ZIP=$1
TMP=$(mktemp -d -- /tmp/onyx-bootstrap-test-XXXXXXXX)
trap 'rm -rf -- "$TMP"' EXIT
export TMPDIR="$TMP"
mkdir -p "$TMP/root/etc" "$TMP/root/usr/lib" "$TMP/root/usr/bin" "$TMP/root/run/systemd/system" "$TMP/root/var/lib/dpkg"
printf 'ID=ubuntu\nVERSION_ID="24.04"\n' > "$TMP/root/usr/lib/os-release"
ln -s ../usr/lib/os-release "$TMP/root/etc/os-release"
printf '#!/bin/sh\nexit 99\n' > "$TMP/root/usr/bin/systemctl"
chmod 0700 "$TMP/root/usr/bin/systemctl"
printf 'Package: systemd\nStatus: install ok installed\nVersion: 1.0\n' > "$TMP/root/var/lib/dpkg/status"
expect_refusal() {
    local name=$1 text=$2; shift 2
    if "$@" >"$TMP/$name.log" 2>&1; then echo "Unexpected success: $name" >&2; exit 1; else local code=$?; fi
    [[ $code == 78 ]] || { cat "$TMP/$name.log" >&2; echo "Unexpected status: $code" >&2; exit 1; }
    grep -Fq "$text" "$TMP/$name.log" || { cat "$TMP/$name.log" >&2; exit 1; }
    printf 'PASS: %s\n' "$name"
}
# Using /dev/fd via process substitution mirrors `bash <(curl ...)`, with a locally verified launcher.
bash <(cat "$ROOT/install.sh") --help | grep -q 'Предваритель\|предваритель'
expect_refusal default_install 'Production-установка недоступна' bash <(cat "$ROOT/install.sh")
expect_refusal install 'Production-установка недоступна' bash "$ROOT/install.sh" --install
expect_refusal migrate 'Production-установка недоступна' bash "$ROOT/install.sh" --migrate
expect_refusal unknown 'Неизвестный режим' bash "$ROOT/install.sh" --bogus
expect_refusal duplicate 'Повторяющийся параметр' bash "$ROOT/install.sh" --preflight --source-archive "$ZIP" --source-archive "$ZIP"
expect_refusal missing_package 'Для плана нужен полный' bash "$ROOT/install.sh" --plan-fresh --source-archive "$ZIP"
expect_refusal inapplicable_key 'не допускаются' bash "$ROOT/install.sh" --preflight --public-key /tmp/key
printf 'malicious bytes\n' > "$TMP/short.zip"
expect_refusal short_archive 'Неверный размер source ZIP' bash "$ROOT/install.sh" --preflight --source-archive "$TMP/short.zip"
cp -- "$ZIP" "$TMP/bad.zip"
printf 'ZZ' | dd of="$TMP/bad.zip" bs=1 count=2 conv=notrunc status=none
mkdir -p "$TMP/fake"
cat > "$TMP/fake/go" <<'BADGO'
#!/bin/sh
: > "$BOOTSTRAP_TEST_RAN"
exit 99
BADGO
cat > "$TMP/fake/unzip" <<'BADUNZIP'
#!/bin/sh
: > "$BOOTSTRAP_TEST_RAN"
exit 99
BADUNZIP
cat > "$TMP/fake/curl" <<'BADCURL'
#!/bin/bash
while (($#)); do
  case $1 in --output) DEST=$2; shift 2 ;; *) shift ;; esac
done
: "${DEST:?}"
cp -- "$BOOTSTRAP_TEST_BAD" "$DEST"
BADCURL
chmod 0700 "$TMP/fake/go" "$TMP/fake/unzip" "$TMP/fake/curl"
export BOOTSTRAP_TEST_RAN="$TMP/executed" BOOTSTRAP_TEST_BAD="$TMP/bad.zip"
expect_refusal local_tamper 'SHA-256 source ZIP не совпадает' env PATH="$TMP/fake:$PATH" bash "$ROOT/install.sh" --preflight --source-archive "$TMP/bad.zip"
expect_refusal download_tamper 'SHA-256 source ZIP не совпадает' env PATH="$TMP/fake:$PATH" bash "$ROOT/install.sh" --preflight
test ! -e "$TMP/executed"
# Real compiler, real verified source archive; no mocked updater.
bash <(cat "$ROOT/install.sh") --preflight --source-archive "$ZIP" --legacy-prefix "$TMP/root" > "$TMP/preflight.log" 2>&1 || { cat "$TMP/preflight.log" >&2; exit 1; }
grep -q 'SHA-256 exact source ZIP подтверждён' "$TMP/preflight.log"
grep -q '"kind": "fresh"' "$TMP/preflight.log"
grep -q '"production_allowed": false' "$TMP/preflight.log"
grep -q 'Ничего не установлено' "$TMP/preflight.log"
test ! -e "$TMP/root/opt"
printf 'PASS: real local preflight from pinned ZIP via process substitution\n'
# Real signature for an intentionally incomplete synthetic release. This is not a production receipt.
mkdir -p "$TMP/package/files/bin"
printf 'synthetic artifact, never execute\n' > "$TMP/package/files/bin/onyx-panel"
chmod 0755 "$TMP/package/files/bin/onyx-panel"
FILE="$TMP/package/files/bin/onyx-panel"
HASH=$(sha256sum -- "$FILE"); HASH=${HASH%% *}
SIZE=$(stat -c '%s' "$FILE")
printf '{"format":1,"version":"4.0.0-preview","sequence":1,"files":[{"path":"bin/onyx-panel","sha256":"%s","size":%s,"mode":493,"service":"onyx-panel"}]}' "$HASH" "$SIZE" > "$TMP/package/manifest.json"
openssl genpkey -algorithm ED25519 -out "$TMP/release.pem" >/dev/null
openssl pkey -in "$TMP/release.pem" -pubout -outform DER | tail -c 32 > "$TMP/release.pub"
openssl pkeyutl -sign -inkey "$TMP/release.pem" -rawin -in "$TMP/package/manifest.json" -out "$TMP/package/manifest.sig"
bash <(cat "$ROOT/install.sh") --plan-fresh --source-archive "$ZIP" --legacy-prefix "$TMP/root" --package "$TMP/package" --public-key "$TMP/release.pub" > "$TMP/plan.log" 2>&1 || { cat "$TMP/plan.log" >&2; exit 1; }
grep -q '"mode": "fresh-install"' "$TMP/plan.log"
grep -q '"panel_artifact_found": true' "$TMP/plan.log"
grep -q '"production_allowed": false' "$TMP/plan.log"
grep -q 'missing_fresh_assets' "$TMP/plan.log"
test ! -e "$TMP/root/opt"
printf 'PASS: real signed fresh plan through verified updater (production locked)\n'
# The private workspace must have been cleaned on success and each refusal.
test -z "$(find "$TMP" -maxdepth 1 -type d -name 'onyx-bootstrap-*' ! -path "$TMP" -print -quit)"
printf 'PASS: no temporary bootstrap directories remain\n'
