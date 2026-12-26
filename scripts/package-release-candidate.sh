#!/usr/bin/env bash
# Developer/CI only: prepare a clean signed local release candidate package.
# Never publish, create a stable tag, download dependencies or run installer.
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$HERE/.." && pwd)"
OUT='' KEY='' SEQUENCE='' VERSION='4.0.0-candidate'
while (($#)); do
    [[ $# -ge 2 ]] || { echo 'Missing option value' >&2; exit 2; }
    case "$1" in
      --output) OUT="$2" ;;
      --private-key) KEY="$2" ;;
      --sequence) SEQUENCE="$2" ;;
      --version) VERSION="$2" ;;
      *) echo 'Unknown package option' >&2; exit 2 ;;
    esac
    shift 2
done
[[ "$OUT" == /* && "$OUT" != / && "$KEY" == /* && "$SEQUENCE" =~ ^[1-9][0-9]*$ && "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+-(candidate|preview|rc[0-9]+)$ ]] ||
    { echo 'Usage: package-release-candidate.sh --output /absolute/new-dir --private-key /offline/release.key --sequence N [--version 4.0.0-candidate]. Stable release is not qualified.' >&2; exit 2; }
[[ -f "$KEY" && ! -L "$KEY" && ! -e "$OUT" && ! -L "$OUT" ]] || { echo 'Private key or unused output location invalid.' >&2; exit 2; }
PARENT="$(dirname -- "$OUT")"
[[ -d "$PARENT" && ! -L "$PARENT" ]] || { echo 'Package parent must already exist.' >&2; exit 2; }
# Refuse to place credentials below the package or permit traversal aliases.
KEY_REAL="$(realpath -e -- "$KEY")"
OUT_REAL="$(realpath -m -- "$OUT")"
[[ "$OUT_REAL" == "$OUT" && "$KEY_REAL" != "$OUT_REAL" && "$KEY_REAL" != "$OUT_REAL/"* ]] ||
    { echo 'Signing key must remain outside the package.' >&2; exit 2; }
STAGE="$(mktemp -d -- "$PARENT/.onyx-release-XXXXXX")"
trap 'rm -rf -- "$STAGE"' EXIT
mkdir -p "$STAGE/files/bin" "$STAGE/scripts"
bash "$HERE/install-update-build.sh" --output "$STAGE/files/bin"
mv -- "$STAGE/files/bin/SHA256SUMS" "$STAGE/BINARY-SHA256SUMS"
cp -- "$ROOT/LICENSE" "$STAGE/files/LICENSE"
chmod 0644 "$STAGE/files/LICENSE"
# Preserve exact upstream/vendor notices accompanying redistributed compiled
# dependencies. Paths are relative to vendor, no rewriting or license merging.
while IFS= read -r -d '' notice; do
    rel="${notice#"$ROOT/vendor/"}"
    dest="$STAGE/files/licenses/vendor/$rel"
    mkdir -p -- "$(dirname -- "$dest")"
    cp -- "$notice" "$dest"
    chmod 0644 "$dest"
done < <(find "$ROOT/vendor" -type f \( -iname 'LICENSE*' -o -iname 'PATENTS*' -o -iname 'NOTICE*' -o -iname 'COPYING*' \) -print0)
[[ -d "$STAGE/files/licenses/vendor" ]] || { echo 'Missing vendored redistribution notices.' >&2; exit 2; }
cp -- "$HERE/install.sh" "$STAGE/scripts/install.sh"
chmod 0755 "$STAGE/scripts/install.sh"
"$STAGE/files/bin/onyx-updater" sign --directory "$STAGE/files" --version "$VERSION" --sequence "$SEQUENCE" \
    --private "$KEY_REAL" --manifest "$STAGE/manifest.json" --signature "$STAGE/manifest.sig" \
    --service bin/onyx-panel=onyx-panel
cat > "$STAGE/README-CANDIDATE.txt" <<TXT
Onyx Panel $VERSION — signed candidate only, not a production release.
No private key, user data, third-party VPN cores, or independent qualification is included.
The installer defaults to read-only preflight. Existing deployments remain unchanged.
Use a trusted locally built installer/updater or independently authenticated
script and executable hashes, not a checksum originating from this same archive.
Embedded updater invocation requires --updater-sha256 from independent trust.
A separate trusted public key and independently signed production qualification
for the exact panel digest are mandatory for a future qualified deployment.
TXT
chmod 0644 "$STAGE/README-CANDIDATE.txt"
(
    cd "$STAGE/files/bin"
    sha256sum -c ../../BINARY-SHA256SUMS
)
# Publish only the local candidate folder, never GitHub or another service.
mv -nT -- "$STAGE" "$OUT"
[[ ! -e "$STAGE" && -f "$OUT/manifest.json" ]] || { echo 'Output unexpectedly already exists.' >&2; exit 2; }
printf 'Local signed candidate package prepared; no installation or publication.\n'
