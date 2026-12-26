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
# Exact independently verified current UI notices. These supplement, not
# replace, the corresponding-source and combined-work review before release.
mkdir -p "$STAGE/files/licenses/ui" "$STAGE/files/licenses/go" "$STAGE/files/docs"
# Private, separate AGPL component from existing authorized bytes only. No
# new font data downloaded, no native embedding and no public permission.
mkdir -p "$STAGE/files/assets/ui-fonts"
printf '%s  %s\n' \
  '43a9849d3ae4e9e76d48a3f183293bb61c4fdcee4cb3adcd2244a310df469dc8' "$ROOT/font-component/dashboard-sans-normal.woff2" \
  'd54c21d9b4e267f10998803d5707e47232e61fef55a1778d47d445df4e759345' "$ROOT/font-component/dashboard-sans-semibold.woff2" | sha256sum -c
for font in dashboard-sans-normal.woff2 dashboard-sans-semibold.woff2; do
    cp -- "$ROOT/font-component/$font" "$STAGE/files/assets/ui-fonts/$font"
    chmod 0644 "$STAGE/files/assets/ui-fonts/$font"
done
cp -- "$ROOT/font-component/README.md" "$STAGE/files/docs/DASHBOARD-FONT-COMPONENT.md"

for notice in URW-COPYING.txt URW-LICENSE.txt OFL-Manrope-4.504.txt OFL-JetBrainsMono-2.211.txt dashboard-sans-LICENSE.txt LICENSE.flag-icons; do
    cp -- "$ROOT/docs/licenses/ui/$notice" "$STAGE/files/licenses/ui/$notice"
    chmod 0644 "$STAGE/files/licenses/ui/$notice"
done
cp -- "$ROOT/docs/FONT-PROVENANCE.md" "$STAGE/files/docs/FONT-PROVENANCE.md"
cp -- "$ROOT/docs/THIRD-PARTY-RELEASE-REVIEW.md" "$STAGE/files/docs/THIRD-PARTY-RELEASE-REVIEW.md"
cp -- "$ROOT/docs/WEB-RELAY-RELEASE-CONTRACT.md" "$STAGE/files/docs/WEB-RELAY-RELEASE-CONTRACT.md"
chmod 0644 "$STAGE/files/docs/"*.md
GOROOT=$("${GO_BIN:-go}" env GOROOT)
cp -- "$GOROOT/LICENSE" "$STAGE/files/licenses/go/LICENSE"
test ! -f "$GOROOT/PATENTS" || cp -- "$GOROOT/PATENTS" "$STAGE/files/licenses/go/PATENTS"
chmod 0644 "$STAGE/files/licenses/go/"*

cp -- "$HERE/install.sh" "$STAGE/scripts/install.sh"
chmod 0755 "$STAGE/scripts/install.sh"
"$STAGE/files/bin/onyx-updater" sign --directory "$STAGE/files" --version "$VERSION" --sequence "$SEQUENCE" \
    --private "$KEY_REAL" --manifest "$STAGE/manifest.json" --signature "$STAGE/manifest.sig" \
    --service bin/onyx-panel=onyx-panel
cat > "$STAGE/README-CANDIDATE.txt" <<TXT
Onyx Panel $VERSION — signed candidate only, not a production release.
No private key, user data, third-party VPN cores, historical WEB relay, or independent qualification is included.
The first-party native WEB relay is included but not independently qualified.
The separately identified existing AGPL dashboard font component is not embedded
in the Go binary and is included for private testing only. Corresponding-source
and distribution obligations must be independently reviewed before any public release.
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
