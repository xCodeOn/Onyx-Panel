#!/usr/bin/env bash
# Developer/CI only: fixtures, never a production migration.
set -Eeuo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE/.."
GO_BIN="${GO_BIN:-go}"
export GOTOOLCHAIN=local
printf '\n==== ONYX PANEL · проверка безопасной миграции ====\n'
printf '  [1/2] Подписанный допуск, снимок и отмена транзакций (fixture)\n'
"$GO_BIN" test -count=1 -v ./internal/migrate ./internal/host ./internal/update
printf '  [2/2] Статическая проверка Go\n'
"$GO_BIN" vet ./internal/migrate ./internal/host ./internal/update
printf '\nPASS: production migration still locked; no host services changed.\n'
