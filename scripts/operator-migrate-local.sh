#!/usr/bin/env bash
# Explicit owner-run local migration; no remote acquisition and no silent consent.
set -euo pipefail
umask 077
usage() { printf '%s\n' 'Usage: operator-migrate-local.sh --package /root/verified-package --public-key /root/trust/release.pub --qualification-key /root/trust/independent.pub --updater-sha256 <independently verified SHA-256>' >&2; exit 2; }
pkg='' pub='' qual='' expected=''
while (($#)); do
  (($# >= 2)) || usage
  case "$1" in
    --package) pkg="$2";;
    --public-key) pub="$2";;
    --qualification-key) qual="$2";;
    --updater-sha256) expected="$2";;
    *) usage;;
  esac
  shift 2
done
[[ $EUID -eq 0 && "$pkg" == /* && "$pub" == /* && "$qual" == /* && "$expected" =~ ^[0-9a-f]{64}$ && -t 0 ]] || usage
up="$pkg/files/bin/onyx-updater"
# Check the path before executing any supplied file, not just inside it.
trusted_file() {
  local p="$1" dir mode
  [[ -f "$p" && ! -L "$p" && "$(realpath -e -- "$p")" == "$p" && "$(stat -c '%u:%h' -- "$p")" == '0:1' ]] || return 1
  mode=$(stat -c '%a' -- "$p")
  (( (8#$mode & 0022) == 0 )) || return 1
  dir=$(dirname -- "$p")
  while :; do
    [[ -d "$dir" && ! -L "$dir" && "$(stat -c '%u' -- "$dir")" == 0 ]] || return 1
    mode=$(stat -c '%a' -- "$dir")
    (( (8#$mode & 0022) == 0 )) || return 1
    [[ "$dir" == / ]] && break
    dir=$(dirname -- "$dir")
  done
}
trusted_file "$up" && trusted_file "$pub" && trusted_file "$qual" && [[ -x "$up" ]] || { echo 'Не найдены точные root-owned файлы или доверенные каталоги.' >&2; exit 3; }
actual=$(sha256sum -- "$up" | cut -d' ' -f1)
[[ "$actual" == "$expected" ]] || { echo 'SHA-256 updater не совпадает.' >&2; exit 3; }
printf '\n  Onyx Panel 4 · миграция владельца\n  Локальный подписанный пакет, проверка и откат.\n\n'
read -r -p 'Подтвердите проверенную полную резервную копию VPS: введите BACKUP VERIFIED: ' backup
[[ "$backup" == 'BACKUP VERIFIED' ]] || { echo 'Отменено. Службы не изменены.'; exit 4; }
ack=$("$up" operator-migration-ack --package "$pkg" --public-key "$pub" --qualification-key "$qual")
printf '\nЭто точная строка принятия риска для данной версии. Прочитайте её и введите вручную:\n%s\n' "$ack"
read -r -p '> ' owner
[[ "$owner" == "$ack" ]] || { echo 'Отменено. Службы не изменены.'; exit 4; }
"$up" operator-prepare-migration --package "$pkg" --public-key "$pub" --qualification-key "$qual" --ack "$owner"
"$up" operator-migrate --package "$pkg" --public-key "$pub" --qualification-key "$qual"
printf '\nМиграция завершена. Проверьте вход, клиентов и службы на своей машине.\n'
