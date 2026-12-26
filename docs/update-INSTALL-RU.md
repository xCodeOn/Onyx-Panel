# Onyx Next — оффлайн установка и безопасная предварительная проверка

> Пока готов только отдельный движок и проверочный установщик. Не заменяйте ими работающую версию 3.1.5. Обычный запуск без параметров выполняет только диагностику; команда `--migrate` завершается отказом до изменений.

## 1. Сборка инструмента

На машине разработчика с Go 1.23 или совместимым инструментарием:

```bash
bash scripts/install-update-build.sh
```

Будет создан статический Linux-инструмент `bin/onyx-updater` (архитектура задаётся `GOARCH=amd64` или `GOARCH=arm64`). Серверу не требуется скачивать или собирать этот инструмент при использовании готового оффлайн-комплекта. Бинарник, скрипт и необходимые артефакты должны соответствовать архитектуре VPS.

## 2. Проверить платформу и старый Onyx без внесения изменений

```bash
bash scripts/install.sh
```

По умолчанию запускается `--preflight`: только чтение ОС и архитектуры, штатных файлов dpkg/systemd, известных путей ядер/записанных версий и признаков существующей установки. Это не исполнение файлов из системы, не сетевой запрос и не проверка фактического состояния сервисов. Поддерживаемая базовая платформа 3.1.5: Ubuntu >=22.04 или Debian >=12, x86_64. Указываемые в отчёте версии ядер — зарегистрированные маркеры, а не заново выполненные бинарники.

Можно также проверить заранее доступный старый архив (без извлечения, вывода данных клиентов и загрузки наружу):

```bash
bash scripts/install.sh --preflight --backup /path/to/old.tar.gz
```

Для отдельной прежней проверки структуры 3.1.5:

```bash
bash scripts/install.sh --inspect
```

Проверяются необходимые файлы установки 3.1.5, признак доменной конфигурации, наличие приватного маршрута, резервных копий. Вывод не раскрывает их значения или имена. Не производится остановка служб, изменение конфигурации, удаление или запись данных. Это предварительная проверка, а не счётчик успешно мигрированных клиентов.

## 3. Проверить оффлайн-комплект

Формат распакованного пакета:

```text
offline-release/
├── manifest.json
├── manifest.sig
└── files/
    └── ... артефакты проверяемого релиза
```

```bash
bash scripts/install.sh --dry-run \
  --package /path/to/offline-release \
  --public-key /trusted/onyx.pub \
  --release-root /opt/onyx-next
```

Команда выводит подписанный план и состояние старого Onyx. Это не установка и не замена на Go. Ключ Ed25519 должен быть заранее проверен и доставлен независимо от самого архива; подложенный вместе с архивом ключ не является основанием доверять ему. Dry-run проверяет подпись и рассчитывает план; содержимое всех новых артефактов проверяется при реальном staging, не при dry-run.


## План новой установки / миграции / следующего обновления

```bash
bash scripts/install.sh --plan-fresh \
  --package /absolute/path/to/offline-release \
  --public-key /trusted/onyx.pub
```

Вместо `--plan-fresh` можно выбрать `--plan-migration` для полного установленного дерева 3.1.5 либо `--plan-update` для уже активированного подписанного Go-релиза. Несовпадающий тип обнаруженной установки отклоняется. План показывает отсутствующие базовые зависимости/артефакты, сохраняемые ядра, объём изменённых файлов и необходимые стадии. Он не загружает файлы, не проверяет реально занятые порты и не стартует службу. При необходимости можно передать три независимых файла допуска: `--qualification`, `--qualification-signature`, `--qualification-key`. Подпись обязана относиться к точной целевой версии и SHA-256 бинарника `bin/onyx-panel`, а не просто к названию релиза. Даже корректный допуск не открывает production в этой предварительной версии.

Для разработчика: `bash scripts/install-preflight-test.sh` проверяет реальный CLI и красивый установщик исключительно на синтетических временных деревьях.

## 4. Изолированная демонстрация транзакции

```bash
bash scripts/install-update-test.sh
```

Сценарий создаёт временные фиктивные данные и моделирует проверочные этапы, удаляя их при завершении. Не запускает VPN или systemd. Ручной режим `--fixture` доступен только в приватной папке внутри `/tmp` с явным маркером `.onyx-fixture`. Не используйте настоящие клиентские данные как fixture.

## 5. Подготовка подписанного комплекта (для разработчика)

```bash
# На доверенной машине. Закрытый ключ хранится вне релиза.
umask 077
bin/onyx-updater keygen --public /trusted/onyx.pub --private /offline/onyx.key

bin/onyx-updater sign \
  --directory /build/offline-release/files \
  --version 4.0.0-preview \
  --sequence 1 \
  --private /offline/onyx.key \
  --manifest /build/offline-release/manifest.json \
  --signature /build/offline-release/manifest.sig \
  --service bin/onyx-panel=onyx-panel
```

Пакет не должен содержать закрытый ключ, клиентские базы, токены или резервные копии реальных пользователей. Пути артефактов относительные; символические ссылки и неподдерживаемые права запрещены. Манифест описывает **полное** дерево релиза, даже если подписанный пакет обновления содержит лишь изменённые файлы.

## Перед настоящей миграцией

Сохраните существующую версию, проверьте полный экспорт личных данных и независимый бэкап. Данный комплект намеренно не проводит реальную миграцию в один шаг, пока не выполнены интеграционные проверки и не подтверждён паритет всех функций. Старая кнопка обновления из GitHub не направляется на этот предварительный комплект и продолжает существовать в старой 3.1.5. Публикация в репозитории не выполнялась.


### Подписанное внешнее обновление после будущего production-допуска

Внешний worker `onyx-panel-web-update.service` использует только фиксированные пути и не запускается из cgroup панели. Он проверяет собственный бинарник по подписанному активному манифесту и независимый допуск текущей панели. Новый пакет дополнительно должен иметь **независимую production-квалификацию**: `qualification.json` и detached raw Ed25519 `qualification.sig` рядом с каталогом `files/`, подписанные ключом `/etc/onyx-panel/qualification.pub`. Допуск содержит точные old/new versions и SHA-256 нового `bin/onyx-panel`, и не заменяется подписью текущего релиза. В signed manifest обязательны `bin/onyx-panel`, `bin/onyx-updater`, `bin/onyx-helper`; единственный обслуживаемый service label — `onyx-panel` / `onyx-panel.service`.

До переключения worker атомарно архивирует проверенную пару в приватный каталог `/etc/onyx-panel/qualifications/<SHA256(version + NUL + panelSHA)>/`. Старый допуск остаётся доступен при rollback; частичный/отличающийся архив отвергается. Durable update journal имеет фазы `switching`, `finalizing`, `rollback`, `rollback-finalizing`. Перед сменой ссылки current старая панель останавливается и подтверждается как inactive с PID=0. После запуска кандидата проверка `/__candidate-health` сверяет настоящий работающий /proc MainPID executable SHA, точную версию и digest; затем durable finalizing и отдельная `/__health` readiness полной runtime-композиции. При сбое новый процесс останавливается, предыдущий release возвращается, обе проверки повторяются перед удалением журнала. Во время журнала пользовательские запросы и фоновые мутации должны оставаться заблокированы. Данные и транспортные ядра не заменяются и не перезапускаются обычным обновлением.

Fixture regression проверяет отказ на второй стадии и восстановление прежнего current с полным двухфазным rollback. Production-gate намеренно остаётся закрытым: ни реальный systemctl, ни HTTP-проверки панели, ни обновление живого сервера не выполнялись.


### Будущий переход со штатной панели 3.1.5

`install.sh --migrate --updater /root/trusted/onyx-updater --updater-sha256 <независимый-SHA256> --package /root/approved-package --public-key /root/release.pub --qualification /root/qualification.json --qualification-signature /root/qualification.sig --qualification-key /root/qualification.pub` вызывает gated `migrate-release`. Сейчас независимый release gate закрыт до полного паритета; CLI возвращает отказ до чтения файлов или хостовых действий. Для восстановления после будущего прерванного запуска сохраняйте тот же оффлайн-комплект и ключи; `onyx-updater recover-migration` принимает те же параметры.

Нативный migration backend хранит отдельный private journal/backup в `/var/lib/onyx-panel-migration`, вне дерева старого состояния. До смены unit он проверяет подписи и точные бинарники, останавливает старые таймеры и Python panel, создаёт и SHA-проверяет приватный архив фиксированных старых state/config путей. Архив сохраняет режим, UID/GID, mtime, symlinks и доступные xattr/ACL; неподдерживаемые hardlinks/special files, изменяющиеся источники и ошибки метаданных приводят к отказу. Rollback создаёт проверенные staging entries рядом с целевыми путями, изолирует неудачные candidate data, восстанавливает старый unit/случайные изменения в покрытых путях и проверяет запуск именно старого Python и его login через loopback. Успех требует отдельно candidate-health и полной native readiness. После candidate-health, ещё под switching-marker и общим lock, проверенные новые supervisor timers активируются, legacy traffic/metrics timers деактивируются; только затем finalizing разрешает полную runtime-композицию. Native helper не принимает мутации под marker/lock. Rollback восстанавливает прежнее timer enablement и state. Завершённый marker архивируется атомарно и не блокирует обычные запросы.

**Профили без активного TUIC:** preflight определяет отсутствие legacy TUIC inbound и активных/неоднозначных TUIC пользователей. Оффлайн-пакет может содержать подписанный stats-enabled `assets/sing-box-stats-linux-amd64` и независимый `core-qualification.json` + `core-qualification.sig` рядом с `manifest.json`. Канонический JSON содержит ровно `release_id`, `target`, `tuic_sha256`; detached Ed25519 подпись отдельным qualification key связывает конкретный подписанный release ID и точный SHA ядра. Сначала проверяются package SHA, фактический stats-enabled build, отсутствующие digest метаданные, старый неизменённый Xray по native renderer, отсутствие старого/конфликтующего systemd TUIC unit, vendor unit/drop-ins/alias и свободный reserved bridge port. Новый bridge key криптографически случаен и никогда не выводится; порт 10087–10119 выбирается по реальному локальному инвентарю. После проверенного приватного metadata backup и durable receipt атомарно устанавливаются только отсутствующие подписанные бинарник, dormant config/unit и private metadata; точная совместимость проверяется повторно. Xray/Caddy/relay/MTProto не перезапускаются, dormant TUIC не запускается. Откат удаляет только записанные новые точные бинарник/unit/temps и возвращает прежние state/ACL, не останавливая ранее существовавший transport.

**Незакрытые live prerequisites:** активные legacy TUIC профили или несовместимый старый Xray требуют отдельной independently qualified transport-switch транзакции. Чистый план конверсии сохраняет старые точные конфиги, credentials/порты и routing и генерирует native dual-core config, но live проверка старого бинарника, гарантированная сохранность счётчиков, последовательность переключения и rollback реальные ядра не подтверждены. Старый audited firewall bootstrap для существующих профилей также остаётся отдельной задачей квалификации. Никакой live migration на реальном VPS в этом preview не выполнялся.


### Будущая новая установка, локальная подготовка пакета

Исходный build-script `bash scripts/install-update-build.sh` собирает три Linux/amd64 executable из локального `vendor` без скачиваний: `onyx-panel`, `onyx-updater`, `onyx-helper` и SHA256SUMS. `scripts/package-release-candidate.sh --output /private/new-candidate --private-key /offline/release.key --sequence N` создаёт только локальный подписанный **candidate** с native binaries и исходными vendor/LICENSE/PATENTS/NOTICE. Стабильная версия не пакуется этим candidate script; production qualification и внешние core assets не подделываются и не загружаются автоматически.

Перед запуском установщика получите доверенный скрипт и updater независимо (проверенная локальная сборка или отдельно опубликованный и аутентифицированный SHA). Нельзя выполнять произвольный бинарник из непроверенного ZIP, чтобы он сам проверил свой архив. Embedded updater и любые production-режимы требуют `--updater-sha256` с **независимо подтверждённым** значением, а не с checksum из того же untrusted ZIP.

Будущая команда `install.sh --install --updater /root/trusted/onyx-updater --updater-sha256 <independent-digest> --package /root/fully-approved-offline-bundle --bootstrap-input /root/private/bootstrap.json --public-key /root/release.pub --qualification /root/qualification.json --qualification-signature /root/qualification.sig --qualification-key /root/qualification.pub`. `--recover-fresh` с теми же входами восстанавливает прерванную новую установку. Требуется полный подписанный оффлайн bundle с лицензированно доставленными точными pinned внешними ядрами, root-owned private bootstrap input и независимое production qualification. В текущем candidate обе команды отклоняются до host IO.

Fresh backend проверяет отсутствие конфликтующих служб, файлов, accounts/ports, формирует private staged artifacts, проверяет compressed архивы и извлечённые exact executable hashes, создаёт только fixed accounts/paths/units с проверкой owner/group/mode, staged immutable release, ACME TLS chain + соответствие key, candidate-health, native supervisor preparation и final readiness. Данные не помечаются установленными до final health. Ошибка/прерывание сохраняет durable receipt; rollback останавливает только записанные новые службы, откатывает записанные accounts/files/owned directories, сохраняет непроверенные или сервисные данные в приватном quarantine. Самостоятельная реальная установка/ACME/протоколы и Linux permissions отдельно квалифицируются; синтетическая staged fixture с injected final readiness fail, crash-safe recovery и no-symlink/no-overwrite проверки прошли.
