#!/usr/bin/env bash
# Onyx Panel 4.0.2 preparatory bootstrap. Trust this script independently.
# Only read-only diagnostics/plans; no operating-system or service installation.
set -Eeuo pipefail
umask 077

readonly SOURCE_URL='https://github.com/xCodeOn/Onyx-Panel/releases/download/4.0.2/Onyx-Panel-4.0.2-Source.zip'
readonly SOURCE_SHA='d98e713dfd6584e7ee9add4a052ce8ab0a10a3789fe434b716fdc3bd599ef09b'
readonly SOURCE_SIZE=8534426
readonly SOURCE_ROOT='Onyx-Panel-4.0.2-Source'

usage() {
    cat <<'HELP'
Onyx Panel 4.0.2 — предварительная диагностика и подписанный план

  bash install.sh --preflight [--source-archive /absolute/source.zip]
  bash install.sh --plan-fresh --package /absolute/package --public-key /trusted/release.pub
  bash install.sh --plan-migration --package /absolute/package --public-key /trusted/release.pub
  bash install.sh --plan-update --package /absolute/package --public-key /trusted/release.pub

  --legacy-prefix /path     Проверка заданного дерева вместо /
  --backup /path/file       Проверка указанного архива без распаковки
  --source-archive /path    Использовать локальную копию точного source ZIP без скачивания
  --qualification FILE --qualification-signature FILE --qualification-key FILE
                           Необязательный независимый допуск (все три файла для плана)

Требуется Linux x86_64, Bash, sha256sum, unzip и уже установленный Go >= 1.24;
для загрузки source ZIP нужен curl. Go toolchain не скачивается, зависимости
собираются только из проверенного vendor в приватном временном каталоге.
Никакая команда установки пакетов или изменения systemd не выполняется.
Обычная установка (без параметров / --install / --migrate) пока заблокирована:
нужен полный подписанный оффлайн-комплект внешних ядер, независимые ключи и
точный проверенный допуск VPS для рабочего бинарника. Прежняя установка и
любой сайт на VPS не изменяются. Скрипт не выдаёт диагностику за установку.

Скачивайте и проверяйте сам bootstrap независимо перед запуском. HTTPS и
проверка SHA-256 исходников не подтверждают подлинность самого bootstrap.
HELP
}

die() { printf 'Onyx: %s\n' "$*" >&2; exit 78; }
blocked() {
    die 'Production-установка недоступна: нет полного квалифицированного подписанного релиза (ядра, независимо доверенные ключи и VPS-допуск). Используйте --preflight или --plan-*; ничего не изменено.'
}

MODE=${1:---install}
case "$MODE" in
    --help|-h) (($# == 1)) || die 'Лишние параметры.'; usage; exit 0 ;;
    --install|--migrate|--recover-fresh|--recover-migration|--update) blocked ;;
    --preflight|--plan-fresh|--plan-migration|--plan-update) shift ;;
    *) usage >&2; die 'Неизвестный режим.' ;;
esac

ARCHIVE='' PREFIX='/' BACKUP='' PACKAGE='' PUBLIC_KEY=''
QUAL='' QUAL_SIG='' QUAL_KEY=''
declare -A SEEN=()
while (($#)); do
    (($# >= 2)) && [[ -n "$2" && "$2" == /* ]] || die 'Параметр должен иметь абсолютный путь.'
    case "$1" in
      --source-archive|--legacy-prefix|--backup|--package|--public-key|--qualification|--qualification-signature|--qualification-key) ;;
      *) die 'Неизвестный параметр.' ;;
    esac
    [[ ! ${SEEN[$1]+already} ]] || die 'Повторяющийся параметр.'
    SEEN[$1]=1
    case "$1" in
      --source-archive) ARCHIVE=$2 ;;
      --legacy-prefix) PREFIX=$2 ;;
      --backup) BACKUP=$2 ;;
      --package) PACKAGE=$2 ;;
      --public-key) PUBLIC_KEY=$2 ;;
      --qualification) QUAL=$2 ;;
      --qualification-signature) QUAL_SIG=$2 ;;
      --qualification-key) QUAL_KEY=$2 ;;
      *) die 'Неизвестный параметр.' ;;
    esac
    shift 2
done
case "$MODE" in
    --preflight)
        [[ -z $PACKAGE && -z $PUBLIC_KEY && -z $QUAL && -z $QUAL_SIG && -z $QUAL_KEY ]] || die 'Параметры подписанного плана не допускаются в --preflight.' ;;
    *)
        [[ -n $PACKAGE && -d $PACKAGE && -f $PACKAGE/manifest.json && -f $PACKAGE/manifest.sig && -d $PACKAGE/files && -n $PUBLIC_KEY && -f $PUBLIC_KEY ]] || die 'Для плана нужен полный локальный пакет и отдельно доверенный --public-key.'
        if [[ -n $QUAL || -n $QUAL_SIG || -n $QUAL_KEY ]]; then
            [[ -f $QUAL && -f $QUAL_SIG && -f $QUAL_KEY ]] || die 'Нужны все три независимых файла допуска.'
        fi ;;
esac
[[ -d $PREFIX ]] || die 'Указанное дерево не существует.'
[[ -z $BACKUP || -f $BACKUP ]] || die 'Указанный архив не существует.'
[[ -z $ARCHIVE || -f $ARCHIVE ]] || die 'Локальная копия исходников не найдена.'
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || die 'Поддерживается Linux x86_64.'
for cmd in sha256sum unzip mktemp mkdir rm cp stat go; do command -v "$cmd" >/dev/null || die "Нет установленной команды $cmd."; done
LOCAL_SOURCE=''
if [[ -z $ARCHIVE && -n ${BASH_SOURCE[0]:-} && -f ${BASH_SOURCE[0]} ]]; then
    maybe=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
    if [[ -f $maybe/go.mod && -d $maybe/vendor && -d $maybe/cmd/onyx-updater ]]; then LOCAL_SOURCE=$maybe; fi
fi
if [[ -z $ARCHIVE && -z $LOCAL_SOURCE ]]; then command -v curl >/dev/null || die 'Нет curl; укажите локальный --source-archive.'; fi

# Trust exact pinned archive bytes, never a checksum downloaded alongside them.
# No extraction, build or invocation before both size and digest match.
[[ ${TMPDIR:-/tmp} == /* && -d ${TMPDIR:-/tmp} ]] || die 'Некорректный TMPDIR.'
WORK=$(mktemp -d -- "${TMPDIR:-/tmp}/onyx-bootstrap-XXXXXXXX") || die 'Не удалось создать временный каталог.'
trap 'rm -rf -- "$WORK"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
ZIP="$WORK/source.zip"
if [[ -n $LOCAL_SOURCE ]]; then
    SOURCE=$LOCAL_SOURCE
    printf 'Onyx: локальные исходники, доверяйте своему checkout.\n'
else
[[ "$SOURCE_SHA" != LOCAL_SOURCE_ONLY ]] || die 'Используйте закреплённый install.sh из main или запустите этот файл из распакованных исходников.'
if [[ -n $ARCHIVE ]]; then
    [[ $(stat -c '%s' -- "$ARCHIVE") == "$SOURCE_SIZE" ]] || die 'Неверный размер source ZIP; сборка не запущена.'
    cp -- "$ARCHIVE" "$ZIP" || die 'Не удалось скопировать source ZIP.'
else
    printf 'Onyx: загрузка закреплённого source ZIP...\n'
    curl -q --proto '=https' --proto-redir '=https' --fail --location --silent --show-error \
        --connect-timeout 15 --max-time 180 --max-filesize "$SOURCE_SIZE" \
        --output "$ZIP" "$SOURCE_URL" || die 'Не удалось загрузить закреплённый source ZIP.'
fi
[[ -f $ZIP && $(stat -c '%s' -- "$ZIP") == "$SOURCE_SIZE" ]] || die 'Неверный размер source ZIP; сборка не запущена.'
CHECK=$(sha256sum -- "$ZIP") || die 'Не удалось вычислить SHA-256.'
[[ ${CHECK%% *} == "$SOURCE_SHA" ]] || die 'SHA-256 source ZIP не совпадает; сборка не запущена.'
printf 'Onyx: SHA-256 exact source ZIP подтверждён.\n'
unzip -q "$ZIP" -d "$WORK" || die 'Не удалось распаковать проверенный source ZIP.'
SOURCE="$WORK/$SOURCE_ROOT"
fi
[[ -f $SOURCE/go.mod && -d $SOURCE/vendor && -d $SOURCE/cmd/onyx-updater ]] || die 'Неожиданная структура source ZIP.'

# Build only the verifier/updater from authenticated source; never apt install,
# go get, or a toolchain download on the host. Keep all caches in our temp root.
(
    cd -- "$SOURCE"
    export GOTOOLCHAIN=local GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOFLAGS='' GOEXPERIMENT=''
    export CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
    export GOCACHE="$WORK/cache" GOPATH="$WORK/gopath" GOMODCACHE="$WORK/modcache" GOTMPDIR="$WORK/gotmp"
    mkdir -p -- "$GOCACHE" "$GOPATH" "$GOMODCACHE" "$GOTMPDIR"
    go version
    go build -mod=vendor -buildvcs=false -trimpath -ldflags '-s -w' -o "$WORK/onyx-updater" ./cmd/onyx-updater
) || die 'Сборка не выполнена: требуется локальный совместимый Go >= 1.24 (без загрузки toolchain).'

ARGS=(--prefix "$PREFIX")
if [[ -n $BACKUP ]]; then ARGS+=(--backup "$BACKUP"); fi
if [[ $MODE == --preflight ]]; then
    "$WORK/onyx-updater" preflight "${ARGS[@]}" || die 'Предварительная проверка не выполнена.'
    printf 'Onyx: диагностика завершена. Ничего не установлено.\n'
else
    case "$MODE" in
      --plan-fresh) EXPECT=fresh-install ;;
      --plan-migration) EXPECT=migrate-3.1.5 ;;
      --plan-update) EXPECT=update-next ;;
    esac
    ARGS+=(--package "$PACKAGE" --public-key "$PUBLIC_KEY" --expect "$EXPECT")
    if [[ -n $QUAL ]]; then ARGS+=(--qualification "$QUAL" --qualification-signature "$QUAL_SIG" --qualification-key "$QUAL_KEY"); fi
    "$WORK/onyx-updater" install-plan "${ARGS[@]}" || die 'Подписанный план не прошёл проверку.'
    printf 'Onyx: подписанный план рассчитан. Ничего не установлено и не запущено.\n'
fi
