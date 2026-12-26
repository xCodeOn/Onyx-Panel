#!/usr/bin/env bash
# End-to-end isolated command and installer qualification. Uses fake binaries
# and a temporary legacy fixture; it does not call systemctl or the old install.
set -Eeuo pipefail
umask 077
cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
GO_BIN="${GO_BIN:-go}"
export GOTOOLCHAIN=local
export NO_COLOR=1
TMP="$(mktemp -d /tmp/onyx-install-fixture.XXXXXX)"
trap 'rm -rf -- "$TMP"' EXIT
UPDATER="$TMP/onyx-updater"
"$GO_BIN" build -buildvcs=false -trimpath -o "$UPDATER" ./cmd/onyx-updater
"$UPDATER" keygen --public "$TMP/release.pub" --private "$TMP/release.key"
for v in 1 2; do
    mkdir -p "$TMP/p$v/files/bin"
    printf 'panel-version-%s\n' "$v" > "$TMP/p$v/files/bin/panel"
    printf 'xray-constant-fixture\n' > "$TMP/p$v/files/bin/xray"
    chmod 0755 "$TMP/p$v/files/bin/"*
    "$UPDATER" sign --directory "$TMP/p$v/files" --version "3.1.$((v+4))" --sequence "$v" \
        --private "$TMP/release.key" --manifest "$TMP/p$v/manifest.json" --signature "$TMP/p$v/manifest.sig" \
        --service bin/panel=onyx-panel --service bin/xray=onyx-panel-xray
done
# Deliberately omit the unchanged bundle from second distribution. The
# installed artifact must be reused after exact hash verification.
rm "$TMP/p2/files/bin/xray"
LEGACY="$TMP/legacy"
ROOT="$TMP/release-root"
mkdir -p "$LEGACY"/{etc/onyx-panel,etc/systemd/system,etc/tproxy-server,etc/onyx-panel-xray,var/lib/onyx-panel/backups} "$ROOT"
chmod 0700 "$LEGACY" "$ROOT"
touch "$LEGACY/.onyx-fixture" "$ROOT/.onyx-fixture"
printf '3.1.5\n' > "$LEGACY/etc/onyx-panel/version"
printf 'fixture-primary\n' > "$LEGACY/etc/onyx-panel/primary-secret"
printf 'fixture-session\n' > "$LEGACY/var/lib/onyx-panel/session.key"
printf '{"users":[{"secret":"fixture-client"}],"subscriptions":[{"key":"fixture-sub"}]}' > "$LEGACY/etc/onyx-panel/users.json"
printf '{"admin":{"hash":"fixture-admin"}}' > "$LEGACY/var/lib/onyx-panel/data.json"
printf '{"profiles":[]}' > "$LEGACY/etc/tproxy-server/profiles.json"
printf '{"inbounds":[]}' > "$LEGACY/etc/onyx-panel-xray/config.json"
printf 'fixture-backup' > "$LEGACY/var/lib/onyx-panel/backups/fixture.tar.gz"
printf '[Service]\nEnvironment=ONYX_DOMAIN=fixture-private.example\nEnvironment=ONYX_PANEL_PATH=/private-fixture\n' > "$LEGACY/etc/systemd/system/onyx-panel.service"
( cd "$LEGACY"; find . -type f -print0 | sort -z | xargs -0 sha256sum ) > "$TMP/legacy-before"
common=(--updater "$UPDATER" --legacy-prefix "$LEGACY" --release-root "$ROOT" --public-key "$TMP/release.pub")
bash scripts/install.sh --dry-run "${common[@]}" --package "$TMP/p1" > "$TMP/plan.log"
test ! -e "$ROOT/current"
grep -q 'DRY RUN' "$TMP/plan.log"
if grep -Eq 'fixture-private\.example|/private-fixture|fixture-client' "$TMP/plan.log"; then
    echo "Legacy secret leaked by preflight" >&2; exit 1
fi
if bash scripts/install.sh --migrate "${common[@]}" --package "$TMP/p1" > "$TMP/migrate.log" 2>&1; then
    echo "Unqualified production install unexpectedly allowed" >&2; exit 1
fi
test ! -e "$ROOT/current"
grep -q 'заблокирована' "$TMP/migrate.log"
"$UPDATER" snapshot-fixture --prefix "$LEGACY" --destination "$TMP/snapshot"
"$UPDATER" restore-fixture --prefix "$TMP/snapshot" --destination "$TMP/restore"
cmp "$TMP/restore/etc/onyx-panel/users.json" "$LEGACY/etc/onyx-panel/users.json"
cmp "$TMP/restore/var/lib/onyx-panel/backups/fixture.tar.gz" "$LEGACY/var/lib/onyx-panel/backups/fixture.tar.gz"
bash scripts/install.sh --fixture "${common[@]}" --package "$TMP/p1" > "$TMP/install1.log"
grep -q 'panel-version-1' "$ROOT/current/bin/panel"
bash scripts/install.sh --fixture "${common[@]}" --package "$TMP/p2" > "$TMP/install2.log"
grep -q 'panel-version-2' "$ROOT/current/bin/panel"
grep -q 'xray-constant-fixture' "$ROOT/current/bin/xray"
"$UPDATER" plan --root "$ROOT" --package "$TMP/p2" --public-key "$TMP/release.pub" | grep -q '"noop": true'
( cd "$LEGACY"; find . -type f -print0 | sort -z | xargs -0 sha256sum ) > "$TMP/legacy-after"
cmp "$TMP/legacy-before" "$TMP/legacy-after"
printf '%s\n' "PASS: signed offline installer plan, legacy redaction, production gate, snapshot/restore, fixture install, changed-only update, no-op, untouched legacy."
