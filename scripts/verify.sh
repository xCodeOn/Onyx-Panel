#!/usr/bin/env bash
# Local, non-deploying verification. Does not install software or access a VPS.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
GO_BIN=${GO_BIN:-go}
export GOTOOLCHAIN=${GOTOOLCHAIN:-local}
printf '\n  ONYX PANEL NEXT  •  SOURCE VERIFICATION\n\n'
"$GO_BIN" version
printf '\n[1/4] Static analysis\n'
"$GO_BIN" vet -mod=vendor ./...
printf '\n[2/4] Native Go tests and race detector\n'
# The native compiler no longer embeds these external assets. Full visual /
# application fixture tests require the separately obtained exact component.
if ! sha256sum --check --status <<'FONT_PINS'
43a9849d3ae4e9e76d48a3f183293bb61c4fdcee4cb3adcd2244a310df469dc8  font-component/dashboard-sans-normal.woff2
d54c21d9b4e267f10998803d5707e47232e61fef55a1778d47d445df4e759345  font-component/dashboard-sans-semibold.woff2
FONT_PINS
then
  printf '%s\n' 'Exact external font-component fixture required; see docs/FONT-PROVENANCE.md. No substitute/download.' >&2
  exit 1
fi
"$GO_BIN" test -mod=vendor -race -count=1 ./...
printf '\n[3/4] Reproducible binary compilation\n'
OUT=$(mktemp -d)
trap 'rm -rf -- "$OUT"' EXIT
"$GO_BIN" build -mod=vendor -buildvcs=false -trimpath -o "$OUT/onyx-panel" ./cmd/onyx-panel
"$GO_BIN" build -mod=vendor -buildvcs=false -trimpath -o "$OUT/onyx-updater" ./cmd/onyx-updater
"$GO_BIN" build -mod=vendor -buildvcs=false -trimpath -o "$OUT/onyx-helper" ./cmd/onyx-helper
"$GO_BIN" build -mod=vendor -buildvcs=false -trimpath -o "$OUT/onyx-web-relay" ./cmd/onyx-web-relay
"$OUT/onyx-panel" --version
sha256sum "$OUT/onyx-panel" "$OUT/onyx-updater" "$OUT/onyx-helper" "$OUT/onyx-web-relay"
printf '\n[4/4] Optional verified actual-core parser tests\n'
if [[ -n ${ONYX_XRAY_BINARY:-} && -n ${ONYX_SINGBOX_BINARY:-} && -n ${ONYX_SINGBOX_STATS_BINARY:-} ]]; then
  "$GO_BIN" test -mod=vendor -count=1 -v ./internal/protocols -run 'TestNativeXrayRenderer|TestNativeSingBoxTUIC'
else
  printf 'Actual parser tests not requested; supply verified binary paths for this optional step.\n'
fi
printf '\nSource verification completed. No claim of live server qualification.\n'
