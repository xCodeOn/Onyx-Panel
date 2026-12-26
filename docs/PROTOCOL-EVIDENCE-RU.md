# Onyx Panel 4.0.0: технические свидетельства протоколов и ограничения

**Статус: исходники и испытания в изолированных Linux fixtures, не допуск на production.** База Python 3.1.5, commit `47c476d093623ec70ab6494b3dd66ceacb708399`. Go 1.26.12. На момент этой проверки production gate закрыт. Реальный VPS, маршрутизаторы, firewall, systemd и действующие VPN-соединения пользователя не изменялись. Все тестовые профили, адреса и ключи синтетические.

## 1. Семь ветвей управления профилями

Повторный `go test -mod=vendor -race` текущих исходников в `internal/engine`, `internal/app`, `internal/host`, `internal/backup`, `internal/migrate`, `internal/protocols` подтвердил семь ветвей `TestTypedRestoreExactRegistryAndRollbackAllProtocols`: создание соответствующего профиля, typed deployment plan, снимок registry/config, восстановление из архивного представления с сохранением байтов и обратное восстановление. Это **не** означает реальный запуск каждого VPN-протокола.

| Протокол | Typed fixture / rollback | Реальная дополнительная проверка | Осталось до production |
|---|---|---|---|
| VLESS/XHTTP | PASS | Xray фактический локальный TCP echo, отказ неверному UUID, счётчики PASS | VPS, внешний TLS/Caddy, интерфейсы клиентов, нагрузка/сеть |
| Hysteria2 | PASS | Xray фактический локальный TCP+UDP echo, отказ неверному паролю, счётчики PASS | Иные клиенты, внешняя сеть, реальный TLS и QUIC в условиях VPS |
| TUIC | PASS | Два ядра реально парсят парные конфиги; stats RPC проверен локальным fixture | Реальный TUIC packet transit и реальные счётчики sing-box не подтверждены (ограничение AF_NETLINK) |
| WEB | PASS | Реально собранный upstream tproxy-server: 8/8 тестов и процесс с TCP echo, каталогом и метриками PASS | Telegram backend, внешняя сеть/Caddy, долгие подключения и реальный systemd restart |
| MTProto | PASS | Native unit/credential/firewall render; mocked lifecycle | Настоящий MTProxy, Telegram, трафик и смена credentials на VPS не испытаны |
| AmneziaWG 2.0 | PASS | Native X25519, профиль/config/DNS, типизированный план интерфейса и restore | Реальное ядро/TUN, handshake, маршрутизация/MTU и firewall на Linux host не испытаны |
| AmneziaWG 3.1 | PASS | Аналогично, отдельная версия и параметры | Аналогично; не заявляется реальная совместимость устройств |

OpenFlux — отдельный компонент, не одна из этих семи ветвей. Есть нативный профиль/controller, проверка binary identity, typed service lifecycle и provider adapter; настоящие аккаунты Mail.ru/OpenFlux, регистрация, устройство, туннель, реальная эксплуатация и лицензирование внешнего компонента не квалифицированы. WARP/Reality/cascade — реальный parser и локальные/injected probe fixtures, не реальная внешняя сеть, аккаунт WARP или измерение внешнего провайдера.

Обновлённые проверки восстановления `TestTypedRestoreRejectsUntrustedArchivedCore`, `TestTypedRestoreReusesPreparedAndPriorPinsWithoutDNS`, `TestQualifiedRestoreHealthFailureForcesOldRuntimeReapply` и `TestExternalRestore*` подтверждают отказ недоверенной конфигурации, immutable runtime pin для rollback и повторное применение старого runtime при отказе после health. Это fixture evidence, не проверка аварийного отключения физического сервера. Координация security-save также покрывается `TestCombinedSecuritySaveCommitAndFailure`, `TestCombinedSecurityCrashBeforeAndAfterOuterCommit`, `TestCoordinatedDeploymentRecoveryFollowsExactOuterReceipt`. Ранние прогоны этих групп предшествовали исправлениям deferred derived artifacts/force rollback; для текущих выводов используется поздний целевой лог ниже. Полная production-проверка остаётся отдельной задачей.

## 2. Xray VLESS/XHTTP и Hysteria2: настоящий локальный транзит

Xray `26.7.28` SHA-256 извлечённого тестового ELF `64d46afb80adea1bf97a0d467e83f4a9ac1ebd0995891e84bca3f1a1d1affb1d`. Фактический тест `TestNativeXrayLocalTransit` / `TestNativeHysteriaLocalTransit` запускался только в отдельном `unshare -Urn` namespace с единственным `lo`, без внешних маршрутов/запросов. Для Hysteria сервер и клиент Xray использовали QUIC и временный ECDSA сертификат с SHA-256 pin, не отключая проверку TLS. В тестовой копии конфигурации разрешён лишь конкретный loopback echo endpoint (для Hysteria отдельно TCP/UDP), остальной выход запрещён. Production renderer не изменён. Первоначальный неизменённый Xray принимал VLESS authentication, но встроенная политика Freedom правильно блокировала loopback как private destination; не следует отключать эту защиту в production.

| Измерение | Результат |
|---|---|
| VLESS/XHTTP TCP | Точный HTTP echo, неправильный UUID не достиг echo, реальный Xray `uplink=96`, `downlink=178`, PASS (0,19 с) |
| Hysteria2 TCP + UDP | Точный HTTP и UDP echo, неправильный пароль не достиг echo, реальные `up=121/down=203`, PASS (0,21 с) |

Это настоящий обмен данными в изолированном процессе, а не только `run -test`. Нет утверждения о внешнем трафике, UDP для VLESS, физической сети, TLS termination Caddy, production RTT/скорости или совместимости сторонних клиентов.

Режим воспроизведения (только независимый test namespace, не запускайте на публичном интерфейсе): собрать `go test -mod=vendor -c -o protocols-fixture.test ./internal/protocols`; после перехода в отдельный loopback-only namespace с активированным `lo` задать `ONYX_XRAY_LOCAL_TRANSIT=1`, `ONYX_XRAY_NETNS_PARENT` равным идентификатору исходного (внешнего для fixture) namespace, `ONYX_XRAY_BINARY` абсолютному пути проверенного ELF; выполнить `./protocols-fixture.test -test.run '^TestNative(Xray|Hysteria)LocalTransit$' -test.v -test.timeout=50s`. Тест сам проверяет различие namespace, интерфейсы, маршруты и SHA, иначе завершает работу до старта сервиса; дочерние процессы останавливает и дожидается завершения. Эти переменные не относятся к установке панели.

## 3. WEB relay: проверка реального upstream

Source pinned `52a5feb7fac38f68da5afef9cedd9b3bfc8473ca`, SHA-256 распакованного tar `af065b07c532236d6576edb7ed7f14f2fabc46b8029a75627f1a1e00cc132c9a` совпадает с bootstrap manifest. Go module `github.com/gorilla/websocket v1.5.3` получен из официального Go module proxy, обе контрольные суммы совпали с upstream `go.sum`. После этого `GOPROXY=off go mod verify` и offline `go build -mod=readonly -buildvcs=false -trimpath ./cmd/tproxy-server` без правок upstream. SHA пересобранного ELF `5d3de39dec66814e8873234fb39c5da16bbd3de5ab0692187936c0e8bc7b5536`; **не** утверждается, что это побайтово тот же release prebuilt.

8/8 upstream тестов выполнено в loopback-only namespace:

- `TestProbingParityAcrossAPIAndStaticPaths`
- `TestStaticSiteLoadsWholeTree`
- `TestPublicFallbackAndCarrierRoundTrip`
- `TestAPIRejectsUnknownBearerAsPublic404`
- `TestHTTPSLanesRoundTripIndependently`
- `TestWebSocketCarrierRoundTrip`
- `TestWebSocketLanesRemainIndependent`
- `TestAdminSurfaceIsSeparate`

Дополнительно реально запущен скомпилированный fixture process: `-check` валидного конфига и отклонение небезопасных прав на profiles; точный публичный HTML; отдельная loopback admin-поверхность `/healthz`, `/readyz`, `/metrics`, публичный `/metrics` отклонён; неправильный API bearer отклонён; точный TCP backend echo и live counter metrics. Atomic replace каталога и управляемый перезапуск собственного test process: старый credential перестал открывать bridge, новый credential работает. Upstream не имеет in-process reload endpoint: испытание **перезапуска**, не безразрывного обновления действующих клиентских сессий. Нет Telegram, внешней сети, реального системного сервиса и production-данных.

## 4. TUIC: parser != transit

- Pinned Xray `26.7.28` реально принял 6/6 исправленных вариантов `TestNativeXrayRenderer`: empty, mixed, IPv6/Reality/hops, routing+WARP+cascade, исправленные leastPing. Некорректный прежний `observatory.subjectSelector` отвергнут как `unknown format of a string list`.
- Stock sing-box `1.14.11` (ELF SHA-256 `3e061edbe5b44c1d6fcaa56858ed68bd3dec500151c2d183f7788dbc130b04a5`) фактически парсит TUIC config и корректно отвергает V2Ray API stats: `v2ray api is not included in this build`.
- Из точного upstream source commit `dd41fd809165ededc39f55d8017713cc7a223b30`, Go 1.26.12, собран отдельный stats-enabled fixture core SHA-256 `246503022bed5a665c77ba3be3450ee400a85aa3503e68077e0c5bce84e1c919` (`with_quic,with_v2ray_api`). Реальный `check` для отдельного TUIC с персонифицированным loopback StatsService и конфигом authenticated XUDP bridge прошёл; Xray проверил парный приватный VLESS bridge. В Go коде исходный статический registry и публичные credentials сохраняются, внутренний HMAC derived bridge credential уникален, внешние WARP/cascade маршруты не теряются на уровне render. Xray bridge user counters отключены, TUIC accounting отдельно.
- `TestTUICStatsRPCAndAccumulation` использует локальный gRPC mock точного upstream StatsService и проверяет накопление/перезапуск счётчиков с fail-closed missing API. Реальные sing-box per-user counter значения ещё не получены.
- Две более ранние изолированные попытки `TestNativeTUICLocalTransit` (обычная и разрешённая изолированная) дошли до запуска Xray, но sing-box остановился на `initialize network: create netlink socket: operation not permitted`. AF_NETLINK недоступен даже в собственном namespace. Не тестировали вне изоляции. **Настоящий TUIC TCP/UDP transit, rejection и counters не подтверждены.** Не выдавать parser и gRPC mock за live traffic. Исторический результат этой попытки зафиксирован в `protocols-parity.md` (отдельный сырой лог не включён в набор финальных хэшей).
- sing-box — отдельный GPL-компонент; отсутствует утверждение, что тестовые ELF включены в исходный архив или могут распространяться без выполнения GPL и предоставления соответствующего исходного кода.

Воспроизведение parser-only: `ONYX_XRAY_BINARY`, `ONYX_SINGBOX_BINARY`, `ONYX_SINGBOX_STATS_BINARY` указывают на отдельно проверенные core binaries; `go test -mod=vendor ./internal/protocols -run 'TestNativeXrayRenderer|TestNativeSingBoxTUIC' -count=1 -v`. Это только `run -test` и `check`, без запуска listeners. `TestNativeTUICLocalTransit` отдельно opt-in, требует реально доступный AF_NETLINK и только тестовый namespace. Не запускать на рабочем VPS с реальными credentials.

## 5. Миграция 3.1.5: неактивный TUIC и активная legacy-конверсия

`PlanLegacyTUICConversion` создаёт pure draft на основе исходного точного registry/config. Три явно различимых случая:

1. `inactive`: нет активных TUIC профилей и старого TUIC inbound. Старый Xray остаётся **побайтово** прежним; отдельный dormant TUIC config не содержит listener. Новый digest/core/unit/bridge metadata могут быть подготовлены только из отдельно проверенного offline signed source и только для отсутствующих путей. Existing metadata authoritative, несовпадение или появление объекта вне транзакции — отказ. Проверяется состояние dormant systemd unit: только inactive, MainPID=0, disabled/not-found; при создании не допускается уже loaded unit. Существующий node federation key — root-owned файл 0600, валидные 32 декодированных raw-URL-base64 байта; исходное значение сохраняется без перезаписи или генерации нового ключа.
2. `already-native`: совместимые установленные Xray bridge и sing-box config не переписываются. Проверяется соответствие registry, digest, порт, приватный listener и ownership процесса, mode/UID/GID, stats tags/route. Это preflight validation, не факт успешно пройденной production-миграции.
3. `legacy-active`: старый TUIC inbound должен точно соответствовать baseline и registry. Публичный порт 9443 и публичные UUID/password сохраняются; выбирается проверенный свободный приватный bridge port, стабильный installation key; прежний `inboundTag=tuic5` точечно заменяется на `tuic-bridge`, сохраняются порядок правил/другие outbounds/inbounds и старые байты для rollback. Неизвестные ссылки на legacy tag, конфликт порта, нестандартный публичный порт (неподдерживаемый фиксированным runtime), другие credentials, двойной/смешанный listener, TLS mismatch, уже активный отдельный core — отказ.

`TestLegacyTUICConversionInactiveAndAlreadyNative`, `TestLegacyTUICConversionPreservesRoutingCredentialsAndRollback`, `TestLegacyTUICConversionRejectsUnsafeVariants` (8 отрицательных вариантов) прошли. Реальный `TestLegacyTUICConversionRealParsers` использовал изолированное копирование config с временными сертификатами; original Xray parser конкретно возвращает **`unknown config id: tuic`** на baseline legacy config, и **две преобразованные конфигурации проходят реальные парсеры**. Никакой процесс не слушал сетевой порт. Это отрицательное доказательство старой несовместимости, а не успешная миграция действующего клиента.

**Критический вывод:** активный legacy config на pinned Xray невозможно объявлять исправно работающим только из-за наличия registry. Автоматический rollback не может гарантировать работающий старый TUIC, если сам старый binary/config не проходит проверку. Для реальной активной конверсии нужны отдельно квалифицированные существующие runtime и доказательство возможности отката, сохранение старых байтов/config/units/counters, проверка будущих двух конфигов, прекращение/перенос сервиса в строго типизированной транзакции (Xray bridge первым, затем отдельный TUIC; при rollback остановить candidate TUIC первым), реальные traffic/health проверки и подтверждение прежнего состояния. До получения независимого допуска production gate закрыт. Реальная остановка старой панели, обновление VPS и автоматическая активная TUIC-конверсия не выполнялись.

## 6. Команды и первичные контрольные суммы

Из корня исходников (обычные offline unit fixtures, локальные моки; отдельный parser env нужен, иначе opt-in parser тесты SKIP):

```sh
go test -mod=vendor -race ./internal/engine ./internal/host ./internal/app ./internal/backup \
  -run 'TestTypedRestore|TestQualifiedRestoreRuntime|TestQualifiedRestoreHealthFailure|TestExternalRestore|TestRestoreDNS|TestCombinedSecurity|TestCoordinatedDeployment|TestDurableRuntimeRollback' -count=1 -v
go test -mod=vendor -race ./internal/migrate \
  -run 'TestLegacyTUICConversion|TestDualCore|TestMigrationCoreQualification' -count=1 -v
go test -mod=vendor -race ./internal/protocols -count=1
```

Ниже — SHA-256 оригинальных QA receipts, только логические имена файлов; сами сырые логи могут не включаться в source ZIP, потому что содержат служебные временные пути. Значения позволяют сверить отдельно предоставленные оригиналы; это не цифровая подпись релиза и не независимый production certificate.

| Лог / результат | SHA-256 |
|---|---|
| `final-node-key-preflight.log` (последние узкие проверки key и dormant unit) | `6c00cb315d16fda9d1a0d9a9cc3a1b0bc9b26d625d5c359279970f7c863866b3` |
| `final-protocol-evidence.log` | `b914918dfcd5e94a89fa0e9acea091af355ec9c12500bc4162d6468260c4e085` |
| `final-native-parsers.log` | `9fcd1a281824c4077fd72108cfdd984e813bf1cd08d75655a447040d34e4bb79` |
| `xray-hysteria-local-transit-udp.log` | `1fa04ce235d2f5b2ce87555024f6680063016f3579d36eb61c77691e1965c1b6` |
| `relay-upstream-tests.log` | `0fdf46c11cba4e31957d0999c6613d14d1e3d85c18557c2df317d1d4263d9913` |
| `relay-actual-local.log` | `ea39d4e6d01b65e1ac5cb72c58722f7ac6ad21491fc40d5e0efd94fd8eb72816` |
| `relay-built.sha256` | `ca9962f4e81831a28aa9652e4bd6f37cfd958b3bd9aa9cb4170a1552bfa0089e` |
| `legacy-tuic-conversion-parser.log` | `0f1e2a6abd7df4fa76dabaaebec24f335c4c7af8b18f8cc0a9189817afcbbe07` |
| `dormant-active-conversion-tests.log` | `00b6881667c74cc8aa914d294bac51acba81b899bb0649ed86bded4b169ed9d2` |
| `final-restore-security-review.log` (ранняя проверка до крайних исправлений) | `31bf4dfd98f464902943c27b3d7be878b34ad7db8ce4e335435bb0a2a0ae9ce2` |

По производительности HTTP отдельно см. `http-performance-current-RU.md`: измерения на snapshot панели, не заявка на сетевую производительность ни одного туннеля.
