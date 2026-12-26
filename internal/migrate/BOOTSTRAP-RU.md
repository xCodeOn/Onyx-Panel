# Onyx Next — подготовка новой установки

`RenderBootstrap` — чистый детерминированный Go-рендерер файлов свежего сервера. **Не установщик production**. Он не генерирует пароли, токены, ключи TLS, AmneziaWG, WARP или другие секреты. Передаваются уже созданные владельцем приватные значения. Никаких реальных сервисов не запускается.

## Вход и артефакты

Вход `BootstrapInput`: домен, ACME email, MTProto host, уникальный приватный маршрут панели `/panel-<32 hex>`, маршрут VLESS `/vless-<24 hex>`, имя администратора и совместимый с 3.1.5 Scrypt hash, MTProto secret, независимые 32-байтовые session и TUIC bridge keys, независимые открытые ключи релиза и допуска, утверждённый SHA-256 stats-enabled sing-box.

Входной файл CLI должен быть обычным приватным файлом 0600 в JSON; бинарные значения записываются Base64. Не передавайте секреты аргументами shell и не включайте файл в ZIP. Команда:

```bash
bash scripts/install.sh --bootstrap-plan --bootstrap-input /private/bootstrap.json
```

выводит только метаданные путей/прав/владельцев/компонентов, не содержимое приватных файлов. RenderBootstrapFixture создаёт файлы исключительно в пустой временной приватной папке и применяет POSIX-режимы, но не делает chown реальных системных пользователей. Повторный запуск в непустой папке запрещён.

## Службы и конфигурации

Сгенерированы 14 systemd-юнитов:

- нативная панель `/opt/onyx-next/current/bin/onyx-panel`, loopback 8090, приватный маршрут и домен;
- отдельная on-demand служба updater с CLI `run-job`;
- Caddy, TProxy relay, основной MTProto, базовый firewall и firewall управляемых профилей;
- Xray для VLESS XHTTP/Hysteria2, отдельный TUIC v5 Core sing-box;
- AWG template, служба и таймер синхронизации TLS, служба и таймер обновления официальной маршрутизации MTProto.

Caddy использует известные маршруты штатной панели 3.1.5: публичные API/подписки/приглашения и приватный маршрут к 8090, VLESS XHTTP h2c на 10000, fallback relay 8080. Admin API Caddy отключён, HTTP→HTTPS и стандартный ACME email сохранены. Public landing использует **исходный стандартный дизайн Onyx** через существующий Go-рендерер externalize (CSS/JS отдельными immutable assets). На публичный fallback выставляется строгий sandbox CSP; его реальное получение должно быть независимо проверено перед публикациями. Канонический шаблон upstream relay прочитан из точно закреплённого исходного архива; сохранены h1/h2, read_header 10s, read_body 60s, response_header_timeout 40s, encode zstd/gzip и HSTS. Реальный Caddy 2.11.4 прошёл adapt --validate и validate в изолированной сети и read-only namespace, без запуска. Это не подтверждает настоящую WEB-передачу, TLS или работоспособность relay; их нужно проверить отдельно.

Базовая конфигурация Relay: приватные 8080/8081, Web proxy-данные через systemd LoadCredential с mode 0400. Primary MTProto использует штатный сервисный аккаунт mtproxy, порты 2398/8888 и лимит -C; relay сохраняет изоляцию IPAddressDeny=any/IPAddressAllow=localhost. Таблица tproxy_backend блокирует внутренние порты вне loopback и связана с nftables.service для повторного применения при его перезапуске; отдельный user-firewall план остаётся совместимым с профильным контроллером. Привилегированная nft-проверка и реальные UFW/nftables операции не проводились.

Xray использует штатный renderer с пустым реестром, TLSReady=false (никаких фиктивных сертификатов). Hysteria UDP8443 и TUIC UDP9443 активируются только после реального пользователя/сертификата. TUIC отдельно размещается по `/opt/onyx-next/cores/sing-box`, конфиг `/etc/onyx-panel-tuic/config.json` и unit `onyx-panel-tuic.service`; будущий контроллер читает приватные bridge ключ и утверждённый fingerprint. Проверка build tags with_quic/with_v2ray_api и фактического stats-порта 10086 обязательна при активации. Пустая конфигурация не включает TUIC. AWG template также не включается сам.

Нативные алгоритмы AWG run/up/down, TLS sync/maintenance и refresh-mtproxy-config перенесены в internal/hosthelpers, с фиксированными типизированными runtime-адаптерами. В bootstrap включены исходные POSIX aliases к новому bin/onyx-helper; бинарник входит в подписанный release. Служба первичного firewall вызывает только helper firewall-init, который сохраняет уже существующую таблицу; script остаётся кандидатом как данные, а не выполняемым при обновлении shell. Нативные фоновые workers уже существуют в коде панели, однако запускаемый production bootstrap должен связать реальные runtime-зависимости; дополнительных фиктивных команд timers не введено.

## Подписанный оффлайн пакет

`BootstrapCoreAssets` описывает архивы, точные пути установки, владельцев, режимы, SHA-256/SHA-512 закреплённой версии и архивные члены. Xray archive также предоставляет geoip/geosite. TUIC digest приходит от независимого утверждённого core receipt, не назначается встроенному тестовому бинарнику автоматически. Никаких бандлов sing-box/GPL или сторонних двоичных файлов из QA в исходный ZIP не копируем.

`VerifyBootstrapBundle` проверяет независимую подпись полного update-манифеста, наличие известных требуемых файлов, размер и SHA-256 каждого, дополнительные baseline-пины, включая SHA-512 Caddy archive и SHA-256 распакованного tar-потока исходников relay. Распаковку/установку архивов не выполняет. Вне явного набора артефактов допускаются только проверенные общедоступные docs/licenses; файлы клиентских данных/ключей/приватного состояния не являются частью подписанного оффлайн-релиза.

## Внешний updater worker

Принят контракт:
- `/var/lib/onyx-panel-update/native-job.json` — приватный JSON того же формата, что нативный NativeUpdateJob панели;
- `/var/lib/onyx-panel-update/native-receipt.json` — приватное долговечное состояние ID/phase/message/durable;
- `/var/lib/onyx-panel-update/packages/...` — явно доставленные оффлайн-артефакты;
- `/etc/onyx-panel/release.pub` — независимый ключ доверия.

`update.JobWorker` пересчитывает актуальный подписанный план, не доверяет операциям из сохранённого job, проверяет ID/sequence/версию, блокирует конкурентное выполнение, записывает точный receipt. Done подтверждается отдельной проверкой активного подписанного релиза. Повтор успешного job не перезапускает службы; сбой health приводит к rollback и failure receipt. Interrupted receipt служит основанием для восстановления только соответствующего job. Реальный unit использует `onyx-updater run-job --prefix /`, который в preview **немедленно отказывается** до доступа к файлам. Прогон `run-job-fixture` требует приватный временный prefix и явный marker. Реальная интеграция scheduler с документом, systemd и проверяемым runtime-controller остаётся обязательной перед выпуском.

Все 14 созданных юнитов проверены настоящим `systemd-analyze verify` в отдельном namespace с read-only host и частными временными директориями (никакой реальной службы не стартовало). Нативные проверки fresh renderer, signed bundle pins и durable worker выполняются на синтетических входах. Production-установка остаётся закрытой до полноценного живого допуска, включая core supply, лицензии, аккаунты/ACL, TLS и работоспособность всех протоколов.


## Реальная квалификация Caddy и замороженного upstream-транспорта

Тест `TestPinnedCaddyBootstrapFixture` имеет явный opt-in через `ONYX_CADDY_PINNED_ARCHIVE`. Архив получен непосредственно из git-объекта Onyx frozen commit `47c476d093623ec70ab6494b3dd66ceacb708399`, файл `assets/caddy_2.11.4_linux_amd64.tar.gz`:
- SHA-256 по исходному `assets/SHA256SUMS`: `527fbf917c39189a1e3b31d34fa955601680b2d5c8055d2a87b8b9588dec7bb9`;
- SHA-512 из исходного install-core.sh: `8220d1f013b6f27510247b2360c9e0ca9f018feebd82515f07635318b34ff9777ccc8fd0b6e6f2486ce3a33fe389fbb7db12d05baa474f4587509fb4f5ebf1c9`;
- извлечённый бинарник SHA-256 `b7105518e3ed1c0761f232e44fc09345535533c9cb0abf0e12809416c7ac64d9`.

Оба исходных пина совпали. В новом Linux network namespace (без маршрутов к внешней сети) и bubblewrap с read-only host и частными /run,/var,/tmp выполнены настоящие `caddy adapt --validate` и `caddy validate`, оба PASS. В адаптированном JSON подтверждены admin disabled, 8090/8080/10000, h2c и sandbox CSP. Никакой запуск Caddy, слушатели, обращение к ACME или выпуск сертификата не проводились.

Файл `assets/tproxy-server-52a5feb.tar.gz` того же commit: SHA-256 сжатого архива `a5be20394fc01ce1cc985fd6469fff768fc45be94d24e2fa64676c12b48318`, SHA-256 tar-потока `af065b07c532236d6576edb7ed7f14f2fabc46b8029a75627f1a1e00cc132c9a`; оба совпали. Из штатных deploy-файлов прочитаны Caddyfile, Caddy/relay/MTProto/firewall и refresh timer units, требования доступа. Renderer приведён к их контрактам; добавление строгого public sandbox CSP и дополнительных внутренних портов в base firewall — намеренное усиление, их совместимость с живым сервисом остаётся отдельной задачей. Оригинальные бинарники и архивы сохранены только в QA вне исходного ZIP.

## Конкретные оставшиеся prerequisites для production

- **Аккаунты и ACL:** план явно описывает системные caddy, tproxy, mtproxy, xray и onyx-openflux, группы/home/nologin. Реальное создание/проверка существующих UID/GID и chown ещё не выполняются. Особенно важно: fixture host transaction пишет JSON конфиги 0600 владельцем процесса; живые Xray и TUIC работают от xray и требуют доступ через root:xray (0640, каталоги 0750, ключ TLS в доступном xray-каталоге). Реальный deployment adapter обязан назначать/сохранять владельца, режим и ACL, проверять чтение от сервисных пользователей и восстанавливать их при rollback. Bootstrap ownership metadata сама по себе этого не делает.
- **Внешние данные и хостовая квалификация:** Telegram public proxy-secret/proxy-multi.conf, лицензированно доставленные ядра/geoip/geosite. Native helpers проверены только на private fixture с mock runtime; реальные TLS probe/ACME, системные AWG интерфейсы, HTTPS fetch, systemctl и typed firewall runtime должны быть квалифицированы под подписанным RuntimePermit. CLI проверяет подписанный helper и отдельный допуск panel, включая собственный SHA-256 по /proc/self/exe; actual fixed-argv Linux adapter реализован, но намеренно отвергает production до release gate. TLS и MTProxy имеют rollback journal, no-op без рестарта, проверку активных зависимостей и захват счётчиков перед рестартом. OpenFlux per-profile unit создаётся только при наличии действительного профиля, а не для пустой установки.
- **Сеть/защита:** провайдерский firewall остаётся обязательным слоем защиты MTProto (как в зафиксированном upstream), реальная проверка правил nft/UFW и их persistence, занятости 80/443/53 и внутренних портов, DNS, HTTP-01/сертификатов, Caddy reload и реальной WEB relay long-poll/transit. Unbound drop-in не заменяет shared config: требуется проверить Include, trust anchor и отсутствие конфликта резолвера.
- **Активация:** действующие daemon/unit users, настоящий привилегированный backend, runtime-controller, API/worker scheduler и подтверждённое обновление вне cgroup панели. Preview CLI по-прежнему запрещает root / и production run-job. При миграции кандидат не должен принимать мутации до commit, а проверка здоровья должна оставаться read-only, с согласованным полным снапшотом. Нет теста реального TLS, Linux systemd запуска или прохождения подключений всеми ядрами.



### Дополнительная проверка фиксированного Xray и служебных путей

Точный Xray 26.7.28 ZIP: SHA-256 `8195d909f1109b8f3d99eefe401a3c451d7bf4af71f24d3815420f77e5dd2a40`. Независимо вычисленный SHA-256 **извлечённого исполняемого xray**: `64d46afb80adea1bf97a0d467e83f4a9ac1ebd0995891e84bca3f1a1d1affb1d`. Опциональная QA-проверка реального frozen архива прошла, включая CRC внутреннего regular member; `BootstrapInput.XrayCoreSHA256` принимает именно этот digest, а `VerifyBootstrapBundle` дополнительно сравнивает его после проверки SHA архива. Подписанный Xray компонент в будущем обновлении требует отдельной повторной квалификации и актуального installer digest.

План создаёт `/var/lib/onyx-panel/probes` (0700 root:root), `/etc/onyx-panel` (0710 root:onyx-openflux, без листинга группы, ключи 0600) и `/etc/onyx-panel/openflux` (0750 root:onyx-openflux). Порт TUIC bridge фиксирован 10087 и сохраняется в installer-owned `tuic-bridge.port`; OpenFlux digest — из frozen signed core pin. Внешние native system-job и restore-job timer units включены в renderer, остаются отключёнными до квалификации. Migration backend меняет OpenFlux ownership только после проверенного приватного metadata backup и durable StateTouched; исходные owner/group/mode/ACL восстанавливаются при rollback. Неподготовленный service account или нестандартные права отклоняются до переключения.

## Новая WEB-relay сборка (после предыдущих зафиксированных QA испытаний)

Предыдущие сведения о закреплённом upstream архиве relay относятся к историческому приватному испытанию; архив и старый бинарник исключены из нового installer-контракта. Новый свежий пакет требует `bin/onyx-web-relay` из собственного Go-кода и независимо подписанный receipt точной сборки; существующий путь `/usr/local/bin/tproxy-server` и имена службы/конфигурации сохраняются ради совместимости. Миграция 3.1.5 пока допускает только явно квалифицированное сохранение установленного исторического relay (без его рестарта и распространения), а полноценная смена relay требует отдельной квалифицированной транзакции. См. `docs/WEB-RELAY-RELEASE-CONTRACT.md`. Production gate не открыт.

### AmneziaWG: отдельный новый pin только для чистой установки

Для новой установки закреплён чистый воспроизводимый MIT userspace upstream `v3.1.20260828` (SHA-256 `5e68f613e2ab9fb68fcad3cf10d6f08b59c9a50168a2f0dab9380a24c0040853`, 5 157 743 байта). Старый изменённый бинарник с неизвестным точным исходником запрещён в новом пакете, включая переименованные копии. Для нового артефакта обязательна независимая подписанная source-build provenance, исходники/рецепт и лицензии. В отдельной VM проверены две двусторонние передачи через TUN (AWG2/3.1). Это не открывает production gate. Миграция 3.1.5 только панели сохраняет ранее установленные AWG, конфигурацию и сервисы; старый маркер обнаружения не заменён новым pin. Автоматической подмены на работающем сервере нет.

### Чистые MTProxy и AWG tools (только новый fresh bundle)

Для новой установки закреплены воспроизводимые MTProxy f36d8af (518 656 байт, SHA-256 `04a373298eb3d3a0c292f5404b06cea6afe09c539a2da42e652102e7e01e1c7f`) и AWG CLI v3.1.20260812 (137 688 байт, SHA-256 `a6b435063770c66fb7c70466933d0cf6cebabe9ef637901196ac7a1399a1d476`); awg-quick из официальных исходников побайтно прежний (`f4bb0f5d63665ade87f0cb9f2185c43515cff09868637eb311f98f65a318722c`). ABI Debian12 GLIBC2.34; MTProxy OpenSSL3.0. Подписанный provenance требует точное имя, размер, SHA, source-build recipe, источники и лицензии. Исторический неизвестный бинарник и несовместимый эксперимент запрещены даже под другим именем. Установленные ранее MTProxy/AWG сохраняются при миграции только панели; version-маркеры legacy не изменяются. В отдельной VM проверены локальная systemd-служба MTProxy, listener/stats и остановка (без настоящего Telegram), а также 2/2 двусторонних TUN probe чистыми AWG CLI+AWG-go. Полный оффлайн bundle: 16 файлов, 10 независимых pins, точный Xray executable. Production gate по-прежнему закрыт.
