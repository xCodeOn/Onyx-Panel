#!/usr/bin/env bash
# Build the independent signed-release executables on a developer/CI machine,
# never on the VPS during installation. No network or toolchain downloads.
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$HERE/.." && pwd)"
cd "$ROOT"
GO_BIN="${GO_BIN:-go}"
OUT="$ROOT/bin"
if (($#)); then
    [[ $# -eq 2 && $1 == --output && $2 == /* ]] || { echo 'Usage: install-update-build.sh [--output /absolute/bin]' >&2; exit 2; }
    OUT="$2"
fi
[[ "$OUT" != / && "$OUT" != "$ROOT" ]] || { echo 'Unsafe binary output root.' >&2; exit 2; }
export GOTOOLCHAIN=local
export GOWORK=off GOPROXY=off GOSUMDB=off GOFLAGS=''
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
"$GO_BIN" version
mkdir -p -- "$OUT"
[[ -d "$OUT" && ! -L "$OUT" ]] || { echo 'Output directory must not be a symlink.' >&2; exit 2; }
STAGE="$(mktemp -d -- "$OUT/.onyx-build-XXXXXX")"
trap 'rm -rf -- "$STAGE"' EXIT
for name in onyx-panel onyx-updater onyx-helper onyx-web-relay; do
    # Keep exact unstripped relay profile independently exercised in the
    # disposable systemd transport tests. The other existing binaries retain
    # their established compact release build. Changing flags changes SHA.
    if [[ "$name" == onyx-web-relay ]]; then
        "$GO_BIN" build -mod=vendor -buildvcs=false -trimpath -o "$STAGE/$name" "./cmd/$name"
    else
        "$GO_BIN" build -mod=vendor -buildvcs=false -trimpath -ldflags '-s -w' -o "$STAGE/$name" "./cmd/$name"
    fi
    chmod 0755 "$STAGE/$name"
done
(
    cd -- "$STAGE"
    sha256sum onyx-panel onyx-updater onyx-helper onyx-web-relay > SHA256SUMS
    chmod 0644 SHA256SUMS
    sha256sum -c SHA256SUMS
)
# Existing unrelated output files are never removed. All known executable
# candidates have compiled before publishing any of them.
for name in onyx-panel onyx-updater onyx-helper onyx-web-relay SHA256SUMS; do
    [[ ! -e "$OUT/$name" || -f "$OUT/$name" ]] && [[ ! -L "$OUT/$name" ]] || { echo "Unsafe existing output: $name" >&2; exit 2; }
done
for name in onyx-panel onyx-updater onyx-helper onyx-web-relay SHA256SUMS; do
    mv -fT -- "$STAGE/$name" "$OUT/$name"
done
printf 'Built and hashed Onyx native panel, updater, helper, WEB-relay (linux/amd64).\n'
