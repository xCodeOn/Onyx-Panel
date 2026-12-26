#!/usr/bin/env bash
# Developer/CI only. Validates the actual one-script read-only UX in fixtures.
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/.."
GO_BIN="${GO_BIN:-go}"
export GOTOOLCHAIN=local
TMP="$(mktemp -d)"
trap 'rm -rf -- "$TMP"' EXIT
UPDATER="$TMP/onyx-updater"
"$GO_BIN" build -buildvcs=false -o "$UPDATER" ./cmd/onyx-updater
ROOT="$TMP/fresh"
mkdir -p "$ROOT/etc" "$ROOT/usr/lib" "$ROOT/usr/bin" "$ROOT/run/systemd/system" "$ROOT/var/lib/dpkg"
printf 'ID=ubuntu\nVERSION_ID="22.04"\n' > "$ROOT/usr/lib/os-release"
ln -s ../usr/lib/os-release "$ROOT/etc/os-release"
printf '#!/bin/sh\nexit 99\n' > "$ROOT/usr/bin/systemctl"
chmod 0700 "$ROOT/usr/bin/systemctl"
printf 'Package: systemd\nStatus: install ok installed\nVersion: 1.0\n' > "$ROOT/var/lib/dpkg/status"
bash scripts/install.sh --updater "$UPDATER" --legacy-prefix "$ROOT" > "$TMP/preflight.log"
grep -q '"kind": "fresh"' "$TMP/preflight.log"
grep -q '"production_allowed": false' "$TMP/preflight.log"
test ! -e "$ROOT/opt"
mkdir -p "$TMP/package/files/bin"
printf 'synthetic native onyx-panel\n' > "$TMP/package/files/bin/onyx-panel"
chmod 0755 "$TMP/package/files/bin/onyx-panel"
"$UPDATER" keygen --public "$TMP/release.pub" --private "$TMP/release.key"
"$UPDATER" sign --directory "$TMP/package/files" --version 4.0.0-preview --sequence 1 \
 --private "$TMP/release.key" --manifest "$TMP/package/manifest.json" \
 --signature "$TMP/package/manifest.sig" --service bin/onyx-panel=onyx-panel
bash scripts/install.sh --plan-fresh --updater "$UPDATER" --legacy-prefix "$ROOT" \
 --package "$TMP/package" --public-key "$TMP/release.pub" > "$TMP/plan.log"
grep -q '"mode": "fresh-install"' "$TMP/plan.log"
grep -q '"panel_artifact_found": true' "$TMP/plan.log"
grep -q '"production_allowed": false' "$TMP/plan.log"
grep -q 'missing_fresh_assets' "$TMP/plan.log"
test ! -e "$ROOT/opt"
mkdir -p "$ROOT/etc/onyx-panel"
printf '3.1.5\n' > "$ROOT/etc/onyx-panel/version"
if bash scripts/install.sh --plan-fresh --updater "$UPDATER" --legacy-prefix "$ROOT" \
 --package "$TMP/package" --public-key "$TMP/release.pub" > "$TMP/partial.log" 2>&1; then
    echo 'Partial legacy tree accepted as fresh' >&2; exit 1
fi
test ! -e "$ROOT/opt"
printf 'PASS: default read-only preflight, signed fresh handoff, partial legacy rejection, production locked.\n'
# Private deterministic fixture input, never a production installation key.
python3 - "$TMP/bootstrap.json" <<'PY'
import base64,json,sys
b=lambda n,c:base64.b64encode(bytes([c])*n).decode()
with open(sys.argv[1],"w") as f:
    json.dump(dict(Domain="private-fixture.example",Email="fixture@private-fixture.example",MTProtoHost="192.0.2.1",
      PanelPath="/panel-0123456789abcdef0123456789abcdef",XrayPath="/vless-0123456789abcdef01234567",
      AdminName="fixture-private-admin",AdminHash=b(48,7),PrimarySecret="a"*32,
      SessionKey=b(32,11),TUICBridgeKey=b(32,12),ReleasePublicKey=b(32,13),QualificationPublicKey=b(32,14),
      TUICCoreSHA256="b"*64,XrayCoreSHA256="64d46afb80adea1bf97a0d467e83f4a9ac1ebd0995891e84bca3f1a1d1affb1d"),f)
PY
chmod 0600 "$TMP/bootstrap.json"
bash scripts/install.sh --bootstrap-plan --updater "$UPDATER" --bootstrap-input "$TMP/bootstrap.json" > "$TMP/bootstrap.log"
grep -q 'onyx-panel-tuic.service' "$TMP/bootstrap.log"
if grep -q 'private-fixture.example\|fixture-private-admin\|0123456789abcdef0123456789abcdef' "$TMP/bootstrap.log"; then
    echo 'Private bootstrap input leaked' >&2; exit 1
fi
if "$UPDATER" run-job --prefix / > "$TMP/worker.log" 2>&1; then
    echo 'Production worker unexpectedly enabled' >&2; exit 1
fi
printf 'PASS: deterministic private bootstrap plan and production worker gate.\n'
