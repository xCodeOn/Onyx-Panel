#!/usr/bin/env bash
# Onyx Next offline install/preflight entry point.
# Production migration remains locked until the native parity gate passes.
set -Eeuo pipefail
umask 077

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BASE="$(cd -- "$HERE/.." && pwd)"
MODE=preflight
LEGACY_PREFIX=/
RELEASE_ROOT=/opt/onyx-next
PACKAGE="$BASE"
PUBLIC_KEY=''
BACKUP=''
QUALIFICATION=''
QUALIFICATION_SIGNATURE=''
QUALIFICATION_KEY=''
EXPECT=''
BOOTSTRAP_INPUT=''
ACQUISITION_STAGE=''
MODE_COUNT=0
declare -A ARG_SEEN=()
select_mode(){ MODE="$1"; MODE_COUNT=$((MODE_COUNT+1)); }
UPDATER="$BASE/bin/onyx-updater"
UPDATER_SHA256=''
UPDATER_EMBEDDED=0
if [[ ! -x "$UPDATER" && -x "$BASE/files/bin/onyx-updater" ]]; then UPDATER="$BASE/files/bin/onyx-updater"; UPDATER_EMBEDDED=1; fi
STEP=0

R='' B='' C_ACCENT='' C_BLUE='' C_WHITE='' C_GREY='' C_AMBER='' C_RED='' C_GREEN=''
if [[ -t 1 && -t 2 && -z "${NO_COLOR:-}" && "${TERM:-}" != dumb ]]; then
    R=$'\e[0m'; B=$'\e[1m'
    C_ACCENT=$'\e[1;38;5;80m'; C_BLUE=$'\e[1;38;5;75m'
    C_WHITE=$'\e[1;38;5;252m'; C_GREY=$'\e[38;5;245m'
    C_AMBER=$'\e[1;38;5;215m'; C_RED=$'\e[1;38;5;203m'; C_GREEN=$'\e[1;38;5;114m'
fi

banner() {
    local version="GO / ENGINE PREVIEW"
    case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
      *[Uu][Tt][Ff]*|*utf8*)
        printf '%s\n' \
        "${C_ACCENT} ██████╗  ███╗   ██╗ ██╗   ██╗ ██╗  ██╗${R}" \
        "${C_BLUE}██╔═══██╗ ████╗  ██║ ╚██╗ ██╔╝ ╚██╗██╔╝${R}" \
        "${C_ACCENT}██║   ██║ ██╔██╗ ██║  ╚████╔╝   ╚███╔╝${R}" \
        "${C_BLUE}██║   ██║ ██║╚██╗██║   ╚██╔╝    ██╔██╗${R}" \
        "${C_ACCENT}╚██████╔╝ ██║ ╚████║    ██║    ██╔╝ ██╗${R}" \
        "${C_BLUE} ╚═════╝  ╚═╝  ╚═══╝    ╚═╝    ╚═╝  ╚═╝${R}" \
        "${C_WHITE} ██████╗  █████╗  ███╗   ██╗ ███████╗ ██╗${R}" \
        "${C_GREY} ██╔══██╗ ██╔══██╗ ████╗  ██║ ██╔════╝ ██║${R}" \
        "${C_WHITE} ██████╔╝ ███████║ ██╔██╗ ██║ █████╗   ██║${R}" \
        "${C_GREY} ██╔═══╝  ██╔══██║ ██║╚██╗██║ ██╔══╝   ██║${R}" \
        "${C_WHITE} ██║      ██║  ██║ ██║ ╚████║ ███████╗ ███████╗${R}" \
        "${C_GREY} ╚═╝      ╚═╝  ╚═╝ ╚═╝  ╚═══╝ ╚══════╝ ╚══════╝${R}"
        ;;
      *) printf '%s\n' "${C_ACCENT}== ONYX PANEL ==${R}" ;;
    esac
    printf '\n%s\n' "${C_AMBER}${B}  ${version}${R}  ${C_GREY}Подписанные релизы · транзакционное обновление${R}"
    printf '%s\n' "${C_GREY}  ------------------------------------------------------------${R}"
}
stage(){ STEP=$((STEP+1)); printf '\n%s\n' "${C_ACCENT}${B}──[ $STEP ]${R}${C_WHITE}${B} $*${R}"; }
ok(){ printf '%s\n' "${C_GREEN}  ✔${R} $*"; }
info(){ printf '%s\n' "${C_GREY}  ·${R} $*"; }
warn(){ printf '%s\n' "${C_AMBER}  ▲${R} $*"; }
die(){ printf '%s\n' "${C_RED}  ✗${R} $*" >&2; exit 78; }

usage(){
    cat <<'HELP'
Onyx Next — безопасный предварительный установщик

  bash scripts/install.sh --dry-run --legacy-prefix / \
      --package /path/to/offline-release --public-key /trusted/onyx.pub \
      --release-root /opt/onyx-next

  bash scripts/install.sh --inspect --legacy-prefix /path/to/legacy-fixture

  bash scripts/install.sh --fixture --package /path/to/offline-release \
      --public-key /trusted/onyx.pub --release-root /tmp/onyx-fixture-DIR

  --preflight     По умолчанию: только локальная проверка платформы, компонентов
                  и существующей установки (без чтения внешних сервисов).
  --plan-fresh    Подписанный оффлайн-план новой установки.
  --bootstrap-plan --bootstrap-input /private/input.json
                  План конкретных конфигураций новой установки; данные не выводятся.
  --plan-migration Подписанный оффлайн-план перехода 3.1.5.
  --plan-update   Подписанный оффлайн-план обновления существующего Go-релиза.
  --backup        Проверить явно указанный архив Onyx без распаковки.
  --qualification --qualification-signature --qualification-key
                  Отдельная подписанная квалификация точного бинарника.
  --acquire-direct --stage /tmp/onyx-private/files
                  Подготовка только подписанных внешних файлов из разрешённых
                  источников. Нужны --package (метаданные), --public-key,
                  --qualification-key, --updater и --updater-sha256.
                  Не устанавливает панель и не активирует службы.
  --dry-run       Только проверка состояния и подписанный план обновления.
  --inspect       Только локальная предварительная проверка 3.1.5.
  --fixture       Прогон транзакционного механизма в отдельном приватном /tmp.
                  Каталог должен содержать .onyx-fixture.
                  Не запускает VPN-компоненты и systemd.
  --migrate       Реальная миграция (заблокирована до проверки полного паритета).
  --recover-migration   Восстановление ранее прерванной квалифицированной миграции.
  --install       Новая установка из полного подписанного оффлайн-комплекта (заблокирована).
  --recover-fresh Восстановление прерванной квалифицированной новой установки.
  --legacy-prefix Путь к существующему дереву Onyx (по умолчанию /).
  --package       Оффлайн-каталог manifest.json, manifest.sig, files/.
  --public-key    Отдельный доверенный открытый ключ (сырой Ed25519, 32 байта).
  --release-root  Отдельный каталог неизменяемых релизов.
  --updater       Путь к предварительно собранному доверенному onyx-updater.
  --updater-sha256 Независимо подтверждённый SHA-256 инструмента; обязателен для
                  embedded updater и любых production действий. Сначала проверьте
                  сам скрипт или используйте доверенный локальный исходный комплект.
  --help          Справка.

В режимах установки и планирования используются только локальные файлы.
Только отдельный --acquire-direct загружает разрешённые подписанные файлы;
сборка на VPS не запускается.
Закрытый ключ отсутствует в пакете, открытый ключ должен быть получен
владельцем независимо от пакета релиза.
HELP
}
while (($#)); do
    case "$1" in
      --acquire-direct) select_mode acquire-direct; shift ;;
      --preflight) select_mode preflight; shift ;;
      --bootstrap-plan) select_mode bootstrap-plan; shift ;;
      --plan-fresh) select_mode install-plan; EXPECT=fresh-install; shift ;;
      --plan-migration) select_mode install-plan; EXPECT=migrate-3.1.5; shift ;;
      --plan-update) select_mode install-plan; EXPECT=update-next; shift ;;
      --dry-run) select_mode plan; shift ;;
      --inspect) select_mode inspect; shift ;;
      --fixture) select_mode fixture; shift ;;
      --migrate) select_mode migrate; shift ;;
      --recover-migration) select_mode recover-migration; shift ;;
      --install) select_mode install-fresh; shift ;;
      --recover-fresh) select_mode recover-fresh; shift ;;
      --legacy-prefix|--package|--public-key|--release-root|--updater|--updater-sha256|--backup|--qualification|--qualification-signature|--qualification-key|--bootstrap-input|--stage)
        [[ $# -ge 2 && -n "$2" ]] || die "Отсутствует значение параметра $1."
        [[ ! ${ARG_SEEN[$1]+defined} ]] || die "Повторяющийся параметр."
        ARG_SEEN[$1]=1
        case "$1" in
          --stage) ACQUISITION_STAGE="$2" ;;
          --legacy-prefix) LEGACY_PREFIX="$2" ;;
          --package) PACKAGE="$2" ;;
          --public-key) PUBLIC_KEY="$2" ;;
          --release-root) RELEASE_ROOT="$2" ;;
          --updater) UPDATER="$2"; UPDATER_EMBEDDED=0 ;;
          --updater-sha256) UPDATER_SHA256="$2" ;;
          --backup) BACKUP="$2" ;;
          --qualification) QUALIFICATION="$2" ;;
          --qualification-signature) QUALIFICATION_SIGNATURE="$2" ;;
          --qualification-key) QUALIFICATION_KEY="$2" ;;
          --bootstrap-input) BOOTSTRAP_INPUT="$2" ;;
        esac
        shift 2 ;;
      --help|-h) usage; exit 0 ;;
      *) usage; die "Неизвестный параметр." ;;
    esac
done
((MODE_COUNT <= 1)) || die "Укажите только один режим."
if [[ "$MODE" == acquire-direct ]]; then
    for name in "${!ARG_SEEN[@]}"; do
        case "$name" in
            --package|--public-key|--qualification-key|--stage|--updater|--updater-sha256) ;;
            *) die "Параметр недопустим для --acquire-direct." ;;
        esac
    done
    for name in --package --public-key --qualification-key --stage --updater --updater-sha256; do
        [[ ${ARG_SEEN[$name]+defined} ]] || die "Для --acquire-direct требуется $name."
    done
    for path in "$PACKAGE" "$PUBLIC_KEY" "$QUALIFICATION_KEY" "$ACQUISITION_STAGE" "$UPDATER"; do
        [[ "$path" == /* ]] || die "Для --acquire-direct нужны абсолютные пути."
    done
elif [[ ${ARG_SEEN[--stage]+defined} ]]; then
    die "--stage разрешён только в --acquire-direct."
fi
banner
stage "Проверка комплекта"
[[ -x "$UPDATER" ]] || die "Нет готового onyx-updater. Нужен собранный оффлайн-комплект; исходники собираются отдельно."
# Do not execute a binary from an unverified archive to authenticate that very
# archive. Explicit independent hash or a trusted locally built external
# updater is the bootstrap of trust; scripts must be independently trusted too.
UPDATER_REAL="$(realpath -e -- "$UPDATER")"
BASE_REAL="$(realpath -e -- "$BASE")"
PACKAGE_REAL="$(realpath -m -- "$PACKAGE")"
if [[ "$UPDATER_REAL" == "$BASE_REAL/files/"* ]] ||
   [[ -f "$PACKAGE_REAL/manifest.json" && -d "$PACKAGE_REAL/files" && "$UPDATER_REAL" == "$PACKAGE_REAL/"* ]]; then
    UPDATER_EMBEDDED=1
fi
UPDATER="$UPDATER_REAL"
if [[ "$UPDATER_EMBEDDED" == 1 || "$MODE" == migrate || "$MODE" == recover-migration || "$MODE" == install-fresh || "$MODE" == recover-fresh || "$MODE" == acquire-direct ]]; then
    [[ "$UPDATER_SHA256" =~ ^[0-9a-f]{64}$ ]] || die "Установка заблокирована: нужен независимо подтверждённый --updater-sha256."
fi
if [[ -n "$UPDATER_SHA256" ]]; then
    [[ "$UPDATER_SHA256" =~ ^[0-9a-f]{64}$ ]] || die "Неверный формат SHA-256."
    if [[ "$MODE" == acquire-direct ]]; then
        # Run the same private snapshot whose digest was checked, not the
        # mutable original path. Never obtain a trust key from the package.
        ACQUISITION_WORK="$(mktemp -d -- /tmp/onyx-acquire-run.XXXXXXXX)" ||
            die "Не удалось создать приватный каталог."
        trap 'rm -rf -- "$ACQUISITION_WORK"' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        cp -- "$UPDATER" "$ACQUISITION_WORK/onyx-updater" ||
            die "Не удалось скопировать инструмент."
        chmod 0700 -- "$ACQUISITION_WORK/onyx-updater"
        UPDATER="$ACQUISITION_WORK/onyx-updater"
    fi
    calculated="$(sha256sum -- "$UPDATER")"
    [[ "${calculated%% *}" == "$UPDATER_SHA256" ]] || die "SHA-256 инструмента не совпадает с доверенным значением."
fi

ok "Инструмент обновления найден."
if [[ "$MODE" == acquire-direct ]]; then
    stage "Подготовка подписанных внешних компонентов"
    "$UPDATER" acquire-direct --package "$PACKAGE" --stage "$ACQUISITION_STAGE" \
        --public-key "$PUBLIC_KEY" --qualification-key "$QUALIFICATION_KEY" ||
        die "Не удалось подготовить подписанные файлы."
    ok "Разрешённые файлы подготовлены. Панель не установлена, службы не запущены."
    warn "Production-установка закрыта."
    exit 0
fi
if [[ "$MODE" == bootstrap-plan ]]; then
    stage "Детерминированный план конфигураций"
    [[ -n "$BOOTSTRAP_INPUT" ]] || die "Укажите приватный входной файл --bootstrap-input."
    "$UPDATER" bootstrap-plan --input "$BOOTSTRAP_INPUT" || die "Входные данные не прошли проверку."
    ok "План рассчитан без публикации конфигураций или запуска служб."
    warn "Production-установка закрыта."
    exit 0
fi
if [[ "$MODE" == preflight || "$MODE" == install-plan ]]; then
    stage "Платформа, установленная панель и ядра"
    args=(--prefix "$LEGACY_PREFIX")
    if [[ -n "$BACKUP" ]]; then args+=(--backup "$BACKUP"); fi
    if [[ "$MODE" == preflight ]]; then
        "$UPDATER" preflight "${args[@]}" || die "Предварительная проверка не выполнена."
        ok "Диагностика завершена без изменений. Production-установка закрыта."
        exit 0
    fi
    stage "Независимая подпись и план установки"
    [[ -n "$PUBLIC_KEY" && -f "$PUBLIC_KEY" ]] || die "Укажите независимый доверенный ключ --public-key."
    args+=(--package "$PACKAGE" --public-key "$PUBLIC_KEY" --expect "$EXPECT")
    if [[ -n "$QUALIFICATION" || -n "$QUALIFICATION_SIGNATURE" || -n "$QUALIFICATION_KEY" ]]; then
        args+=(--qualification "$QUALIFICATION" --qualification-signature "$QUALIFICATION_SIGNATURE" --qualification-key "$QUALIFICATION_KEY")
    fi
    "$UPDATER" install-plan "${args[@]}" || die "Подписанный план не прошёл проверку."
    ok "План рассчитан локально. Ничего не установлено, не запущено и не загружено."
    warn "Production-установка закрыта до независимой квалификации."
    exit 0
fi
if [[ "$MODE" == install-fresh || "$MODE" == recover-fresh ]]; then
    stage "Проверка допуска новой установки"
    [[ "$LEGACY_PREFIX" == "/" ]] || die "Реальная установка заблокирована для любых деревьев кроме /."
    "$UPDATER" "$MODE" --package "$PACKAGE" --bootstrap-input "$BOOTSTRAP_INPUT" --public-key "$PUBLIC_KEY" --qualification "$QUALIFICATION" --qualification-signature "$QUALIFICATION_SIGNATURE" --qualification-key "$QUALIFICATION_KEY" ||
        die "Допуск новой установки не подтверждён или транзакция не завершена. Сохраните локальный подписанный комплект."
    if [[ "$MODE" == recover-fresh ]]; then ok "Восстановление завершено."; else ok "Новая установка подтверждена двумя проверками готовности."; fi
    exit 0
fi
if [[ "$MODE" == inspect || "$MODE" == plan ]]; then
    stage "Совместимость с Onyx 3.1.5"
    "$UPDATER" inspect-legacy --prefix "$LEGACY_PREFIX" || die "Существующее дерево не прошло предварительную проверку."
    info "Проверка не показывает домен, секретный маршрут, клиентов, ключи или имена backup-файлов."
    info "Все существующие настройки и службы оставлены без изменения."
    if [[ "$MODE" == inspect ]]; then
        ok "Предварительная проверка завершена."; exit 0
    fi
fi
if [[ "$MODE" == migrate || "$MODE" == recover-migration ]]; then
    stage "Проверка допуска миграции"
    [[ "$LEGACY_PREFIX" == "/" ]] || die "Реальная миграция заблокирована для любых деревьев кроме /."
    action=migrate-release; if [[ "$MODE" == recover-migration ]]; then action=recover-migration; fi
    "$UPDATER" "$action" --package "$PACKAGE" --public-key "$PUBLIC_KEY" --qualification "$QUALIFICATION" --qualification-signature "$QUALIFICATION_SIGNATURE" --qualification-key "$QUALIFICATION_KEY" ||
        die "Допуск миграции не подтверждён или транзакция не завершена. При прерывании сохраните оффлайн-комплект и private backup."
    if [[ "$MODE" == recover-migration ]]; then ok "Восстановление завершено."; else ok "Миграция подтверждена двумя проверками готовности."; fi
    exit 0
fi
stage "Проверка подписи релиза и план"
[[ -n "$PUBLIC_KEY" && -f "$PUBLIC_KEY" ]] || die "Укажите независимый доверенный ключ --public-key."
[[ -f "$PACKAGE/manifest.json" && -f "$PACKAGE/manifest.sig" && -d "$PACKAGE/files" ]] || die "Неполный оффлайн-комплект."
"$UPDATER" plan --root "$RELEASE_ROOT" --package "$PACKAGE" --public-key "$PUBLIC_KEY" ||
    die "Проверка подписи, хэшей или версии не пройдена."
ok "План рассчитан без скачивания и переключения сервисов."
if [[ "$MODE" == plan ]]; then
    ok "DRY RUN — никаких изменений."; exit 0
fi
stage "Транзакционный тест в отдельном каталоге"
[[ "$MODE" == fixture ]] || die "Недопустимый режим."
warn "Это изолированный тест движка, не установка VPN-сервера."
"$UPDATER" apply-fixture --root "$RELEASE_ROOT" --package "$PACKAGE" --public-key "$PUBLIC_KEY" ||
    die "Тест транзакции завершился ошибкой. Текущая установка не затронута."
ok "Изолированный релиз активирован в fixture. Production-миграция закрыта."
