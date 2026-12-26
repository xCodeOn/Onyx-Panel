#!/usr/bin/env bash
# No network, external asset, production credentials or daemon. Real updater
# confirms malformed metadata fails; the recording stub checks exact argv.
set -Eeuo pipefail
umask 077
cd "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d /tmp/onyx-acquire-lab.XXXXXX)"
trap 'rm -rf -- "$TMP"' EXIT
GO_BIN="${GO_BIN:-go}"
mkdir "$TMP/package" "$TMP/stage"
touch "$TMP/release.pub" "$TMP/independent.pub"
export ARGS_LOG="$TMP/argv"
cat > "$TMP/stub" <<'STUB'
#!/usr/bin/env bash
printf '%s\0' "$@" > "$ARGS_LOG"
STUB
chmod 0700 "$TMP/stub"
sha=$(sha256sum "$TMP/stub"); sha=${sha%% *}
args=(--package "$TMP/package" --public-key "$TMP/release.pub" --qualification-key "$TMP/independent.pub" --stage "$TMP/stage")
reject() {
    rm -f "$ARGS_LOG"
    if bash scripts/install.sh "$@" > "$TMP/log" 2>&1; then
        echo 'Unexpectedly accepted malformed acquisition invocation' >&2; exit 1
    fi
    test ! -e "$ARGS_LOG"
    test -z "$(find "$TMP/stage" -mindepth 1 -print -quit)"
}
reject --acquire-direct "${args[@]}" --updater "$TMP/stub"
reject --acquire-direct "${args[@]}" --updater "$TMP/stub" --updater-sha256 "$(printf '%064d' 0)"
reject --acquire-direct "${args[@]}" --updater "$TMP/stub" --updater-sha256 "$sha" --migrate
reject --acquire-direct "${args[@]}" --updater "$TMP/stub" --updater-sha256 "$sha" --legacy-prefix /
reject --acquire-direct "${args[@]}" --updater "$TMP/stub" --updater-sha256 "$sha" --stage "$TMP/stage"
reject --preflight --stage "$TMP/stage" --updater "$TMP/stub"
reject --acquire-direct --package relative --public-key "$TMP/release.pub" --qualification-key "$TMP/independent.pub" --stage "$TMP/stage" --updater "$TMP/stub" --updater-sha256 "$sha"
bash scripts/install.sh --acquire-direct "${args[@]}" --updater "$TMP/stub" --updater-sha256 "$sha" > "$TMP/log"
printf '%s\0' acquire-direct --package "$TMP/package" --stage "$TMP/stage" --public-key "$TMP/release.pub" --qualification-key "$TMP/independent.pub" > "$TMP/expected"
cmp "$TMP/expected" "$ARGS_LOG"
grep -q 'Production-установка закрыта' "$TMP/log"
test -z "$(find "$TMP/stage" -mindepth 1 -print -quit)"
"$GO_BIN" build -mod=vendor -buildvcs=false -o "$TMP/onyx-updater" ./cmd/onyx-updater
sha=$(sha256sum "$TMP/onyx-updater"); sha=${sha%% *}
reject --acquire-direct "${args[@]}" --updater "$TMP/onyx-updater" --updater-sha256 "$sha"
grep -q 'Не удалось подготовить' "$TMP/log"
printf 'PASS: 9 checks (exact shell handoff, seven refusals before execution, actual native refusal of malformed signed input). No external download or installation.\n'
