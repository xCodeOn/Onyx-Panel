#!/usr/bin/env bash
# Private operator-accepted migration candidate assembly ONLY.
# No install, network, publication, production qualification or release tag.
set -Eeuo pipefail
umask 077
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$HERE/.." && pwd)"
OUT='' KEY='' PUB='' QPUB='' SEQ='' RELAY='' STATS='' VERSION='4.0.1'
die(){ printf '%s\n' "$*" >&2; exit 2; }
while (($#)); do
    [[ $# -ge 2 ]] || die 'Missing option value'
    case "$1" in
      --output) OUT="$2";;
      --private-key) KEY="$2";;
      --public-key) PUB="$2";;
      --qualification-key) QPUB="$2";;
      --sequence) SEQ="$2";;
      --version) VERSION="$2";;
      --relay) RELAY="$2";;
      --local-stats-core) STATS="$2";;
      *) die 'Unknown operator-trial package option';;
    esac
    shift 2
done
[[ "$VERSION" =~ ^4\.[0-9]+\.[0-9]+$ && "$SEQ" =~ ^[1-9][0-9]*$ && "$OUT" == /* && "$OUT" != / && "$KEY" == /* && "$PUB" == /* && "$QPUB" == /* && "$RELAY" == /* ]] ||
    die 'Usage: package-operator-trial.sh --output /absolute/new-dir --private-key /offline/release.key --public-key /trusted/release.pub --qualification-key /trusted/independent.pub --sequence N [--version 4.x.y] --relay /absolute/verified-untagged-relay [--local-stats-core /absolute/local-stats-core]'
[[ "$(realpath -m -- "$OUT")" == "$OUT" && ! -e "$OUT" && ! -L "$OUT" ]] || die 'Output must be a new canonical directory'
[[ "$OUT" != "$ROOT" && "$OUT" != "$ROOT/"* ]] || die 'Output must be outside source checkout'
PARENT="$(dirname -- "$OUT")"
[[ -d "$PARENT" && ! -L "$PARENT" ]] || die 'Output parent must already exist'
for p in "$KEY" "$PUB" "$QPUB" "$RELAY"; do
    [[ -f "$p" && ! -L "$p" && "$(realpath -e -- "$p")" == "$p" ]] || die 'Input must be a regular canonical file'
    [[ "$p" != "$OUT" && "$p" != "$OUT/"* ]] || die 'Trust inputs/artifacts must remain outside output'
done
[[ $(stat -c '%s' "$KEY") == 64 && $(stat -c '%s' "$PUB") == 32 && $(stat -c '%s' "$QPUB") == 32 ]] || die 'Expected raw Ed25519 64-byte release private and 32-byte public keys'
[[ $((8#$(stat -c '%a' "$KEY") & 077)) == 0 ]] || die 'Release signing key must be owner-only'
if cmp -s -- "$PUB" "$QPUB"; then die 'Distinct release and independent qualification trust public keys required'; fi
RELAY_SHA='2d2133d6459d67e3b092fda8eeacd32b1025ef7c3b15a2dee829ccf387366536'
STATS_SHA='246503022bed5a665c77ba3be3450ee400a85aa3503e68077e0c5bce84e1c919'
[[ "$(sha256sum -- "$RELAY" | cut -d' ' -f1)" == "$RELAY_SHA" ]] || die 'Exact previously tested untagged native relay required'
if [[ -n "$STATS" ]]; then
    [[ "$STATS" == /* && -f "$STATS" && ! -L "$STATS" && "$(realpath -e -- "$STATS")" == "$STATS" && "$STATS" != "$OUT/"* ]] || die 'Local stats core must be an explicit regular canonical file'
    [[ "$(sha256sum -- "$STATS" | cut -d' ' -f1)" == "$STATS_SHA" ]] || die 'Exact independently reproduced local stats core required'
fi

GO_BIN="${GO_BIN:-go}"
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off GOFLAGS=''
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
"$GO_BIN" version
STAGE="$(mktemp -d -- "$PARENT/.onyx-operator-package-XXXXXX")"
trap 'rm -rf -- "$STAGE"' EXIT
mkdir -p "$STAGE/files/bin" "$STAGE/files/assets/ui-fonts" "$STAGE/files/docs" "$STAGE/files/licenses/vendor" "$STAGE/files/licenses/go" "$STAGE/files/licenses/ui"
cd "$ROOT"
# Only these three native binaries receive the operator build tag. Never
# tag/rebuild the qualified relay identity; verify the supplied bytes again.
for name in onyx-panel onyx-helper onyx-updater; do
    "$GO_BIN" build -mod=vendor -buildvcs=false -trimpath -tags onyx_operator_trial -ldflags '-s -w' -o "$STAGE/files/bin/$name" "./cmd/$name"
    chmod 0755 "$STAGE/files/bin/$name"
    "$GO_BIN" version -m "$STAGE/files/bin/$name" | grep -Eq '^[[:space:]]*build[[:space:]]+-tags=onyx_operator_trial$' || die 'Tagged trial build metadata missing'
done
cp -- "$RELAY" "$STAGE/files/bin/onyx-web-relay"
chmod 0755 "$STAGE/files/bin/onyx-web-relay"
printf '%s  %s\n' "$RELAY_SHA" "$STAGE/files/bin/onyx-web-relay" | sha256sum -c
if [[ -n "$STATS" ]]; then
    cp -- "$STATS" "$STAGE/files/assets/sing-box-stats-linux-amd64"
    chmod 0755 "$STAGE/files/assets/sing-box-stats-linux-amd64"
    printf '%s  %s\n' "$STATS_SHA" "$STAGE/files/assets/sing-box-stats-linux-amd64" | sha256sum -c
fi
printf '%s  %s\n' \
    '43a9849d3ae4e9e76d48a3f183293bb61c4fdcee4cb3adcd2244a310df469dc8' "$ROOT/font-component/dashboard-sans-normal.woff2" \
    'd54c21d9b4e267f10998803d5707e47232e61fef55a1778d47d445df4e759345' "$ROOT/font-component/dashboard-sans-semibold.woff2" | sha256sum -c
for font in dashboard-sans-normal.woff2 dashboard-sans-semibold.woff2; do
    cp -- "$ROOT/font-component/$font" "$STAGE/files/assets/ui-fonts/$font"
    chmod 0644 "$STAGE/files/assets/ui-fonts/$font"
done
cp -- "$ROOT/LICENSE" "$STAGE/files/LICENSE"
cp -- "$ROOT/font-component/README.md" "$STAGE/files/docs/DASHBOARD-FONT-COMPONENT.md"
for notice in URW-COPYING.txt URW-LICENSE.txt OFL-Manrope-4.504.txt OFL-JetBrainsMono-2.211.txt dashboard-sans-LICENSE.txt LICENSE.flag-icons; do
    cp -- "$ROOT/docs/licenses/ui/$notice" "$STAGE/files/licenses/ui/$notice"
done
while IFS= read -r -d '' notice; do
    rel="${notice#"$ROOT/vendor/"}"
    dest="$STAGE/files/licenses/vendor/$rel"
    mkdir -p -- "$(dirname -- "$dest")"
    cp -- "$notice" "$dest"
done < <(find "$ROOT/vendor" -type f \( -iname 'LICENSE*' -o -iname 'PATENTS*' -o -iname 'NOTICE*' -o -iname 'COPYING*' \) -print0)
GOROOT="$("$GO_BIN" env GOROOT)"
cp -- "$GOROOT/LICENSE" "$STAGE/files/licenses/go/LICENSE"
test ! -f "$GOROOT/PATENTS" || cp -- "$GOROOT/PATENTS" "$STAGE/files/licenses/go/PATENTS"
for f in FONT-PROVENANCE.md THIRD-PARTY-RELEASE-REVIEW.md WEB-RELAY-RELEASE-CONTRACT.md OPERATOR-TRIAL-4.0.1-RU.md; do
    cp -- "$ROOT/docs/$f" "$STAGE/files/docs/$f"
done
# This is not a distributable GPL source offer. Optional local stats inputs
# must be kept alongside their independently reviewed corresponding source,
# linked sources/notices and exact recipe outside this private package.
if [[ -n "$STATS" ]]; then
    cat > "$STAGE/files/docs/LOCAL-SING-BOX-SOURCE.md" <<'TXT'
Optional exact local GPL-3-or-later sing-box stats-enabled core:
Source https://github.com/SagerNet/sing-box/tree/dd41fd809165ededc39f55d8017713cc7a223b30
Archive SHA-256 1d28fdc10a4145876fb20f10f95b9294aaaa76ba17bec76d419731286f4f8f64.
Go 1.26.12 linux/amd64/v1 CGO=0; go build -mod=readonly -buildvcs=false -trimpath -tags with_quic,with_v2ray_api -ldflags '-X github.com/sagernet/sing-box/constant.Version=1.14.11 -s -w' ./cmd/sing-box
Exact output SHA-256 246503022bed5a665c77ba3be3450ee400a85aa3503e68077e0c5bce84e1c919.
For operator's own local trial only. Keep complete source, linked module
sources, GPL and other notices and build materials alongside this component;
this text is not a fulfillment of applicable public corresponding-source
obligations or a production certification. Do not distribute.
TXT
fi
find "$STAGE/files/docs" "$STAGE/files/licenses" -type f -exec chmod 0644 {} +
chmod 0644 "$STAGE/files/LICENSE"
UPDATER="$STAGE/files/bin/onyx-updater"
"$UPDATER" sign --directory "$STAGE/files" --version "$VERSION" --sequence "$SEQ" \
    --private "$KEY" --manifest "$STAGE/manifest.json" --signature "$STAGE/manifest.sig" \
    --service bin/onyx-panel=onyx-panel
# Read-only local verification of signature against separately supplied public
# key; no operation on real installation roots and no operator acceptance.
mkdir -m 0700 "$STAGE/.verify-root"
"$UPDATER" plan --root "$STAGE/.verify-root" --package "$STAGE" --public-key "$PUB" > "$STAGE/PLAN.json"
rm -rf -- "$STAGE/.verify-root"
# Exact signed manifest/list/bytes/modes verification, no key material output.
python3 - "$STAGE" "$SEQ" "$VERSION" <<'PY'
import hashlib, json, pathlib, stat, sys
p=pathlib.Path(sys.argv[1]); m=json.loads((p/'manifest.json').read_text())
assert m['version']==sys.argv[3] and m['sequence']==int(sys.argv[2])
files={f.relative_to(p/'files').as_posix():f for f in (p/'files').rglob('*') if f.is_file()}
assert set(files)=={a['path'] for a in m['files']}
for a in m['files']:
    f=files[a['path']]
    assert not f.is_symlink() and f.stat().st_nlink==1 and f.stat().st_size==a['size']
    assert stat.S_IMODE(f.stat().st_mode)==a['mode']
    with f.open('rb') as r: assert hashlib.file_digest(r,'sha256').hexdigest()==a['sha256']
    assert a.get('service','')==('onyx-panel' if a['path']=='bin/onyx-panel' else '')
    if a['path'] not in ('bin/onyx-panel','bin/onyx-helper','bin/onyx-updater','bin/onyx-web-relay','assets/ui-fonts/dashboard-sans-normal.woff2','assets/ui-fonts/dashboard-sans-semibold.woff2','assets/sing-box-stats-linux-amd64'):
        assert a['mode']==0o644 and a['size']<=4*1024*1024
        text=f.read_bytes();assert b'\x00' not in text;text.decode('utf-8')
        assert not any(v.startswith('.') or 'secret' in v.lower() or 'private' in v.lower() for v in pathlib.PurePosixPath(a['path']).parts)
print(f"Verified {len(files)} signed local files, manifest SHA-256 {hashlib.sha256((p/'manifest.json').read_bytes()).hexdigest()}")
PY
(
    cd "$STAGE/files"
    find . -type f -print0 | sort -z | xargs -0 sha256sum
) > "$STAGE/ASSET-SHA256SUMS"
cat > "$STAGE/README-OPERATOR-TRIAL.txt" <<'TXT'
PRIVATE OPERATOR-ACCEPTED TRIAL, not a production release.
Exact version and sequence are in the signed manifest.
No private key, release/qualification public key, qualification receipt or host
state is contained here. Use independently trusted keys and updater identity.
The normal build remains production-locked; the three native trial executables
require exact host-local operator acceptance. The native relay is the tested
untagged digest; an existing legacy relay is preserved, not silently switched.
Read files/docs/OPERATOR-TRIAL-4.0.1-RU.md before any authorized host action.
This package contains a separate AGPL dashboard font component, original
notices and optional operator's exact locally acquired GPL stats binary.
No publication, automatic upgrade, or claim of all functions passing.
TXT
chmod 0644 "$STAGE/ASSET-SHA256SUMS" "$STAGE/README-OPERATOR-TRIAL.txt" "$STAGE/PLAN.json"
mv -nT -- "$STAGE" "$OUT"
[[ ! -e "$STAGE" && -f "$OUT/manifest.json" ]] || die 'Output unexpectedly exists'
printf 'Local signed %s operator trial package assembled: %s\n' "$VERSION" "$OUT"
printf 'No install, production qualification, public key distribution or publication performed.\n'
