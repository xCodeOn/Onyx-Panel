# Web Push: нативный Go-порт

`internal/webpush` переносит пустой VAPID ping Onyx-Panel: service worker сам забирает уведомления из /notifications. Payload не отправляется, следовательно RFC 8291 encryption не требуется. Никакого имитированного подтверждения доставки.

- Совместимое хранилище `/var/lib/onyx-panel-update/push-vapid.pem`, `push-vapid.json`, `push-subscriptions.json`; в тестовом корне используется соответствующая папка. SEC1 P-256 PEM от OpenSSL читается Go; PKCS#8 P-256 также поддерживается. Публичный ключ — несжатая точка base64url. При отсутствии public JSON он восстанавливается из существующего private key; при несовпадении ключей или orphan public record — ошибка, а не незаметная ротация ключа.
- ES256 JWT: aud — HTTPS origin конечного сервиса без default :443, exp — 12 часов, sub — mailto:onyx-panel@users.noreply.github.com, подпись R||S размером 64 байта. Authorization: vapid t=JWT, k=public. POST с Content-Length 0, TTL 120, Urgency normal.
- Проверяется фактическая точка NIST P-256 (p256dh 65 байт, первый 0x04, принадлежность кривой) и секрет auth (16 байт). Допускается стандартный padded/unpadded base64url, хранится canonical unpadded. Только HTTPS-путь без userinfo/fragment, порта кроме 443 и локальных адресов; ограничение длины.
- До 500 подписок, last-wins по endpoint. AtomicJSON и общий file lock, 0600, не читаются symlink и специальные файлы. Невалидный JSON не перезаписывается. Endpoint/keys не попадают в сообщения об ошибке.
- `Store.Notify(ctx, HTTPDoer)` требует явно переданного клиента. Для реального разрешённого отправления доступен `NewHTTPClient(nil)`: TLS ≥1.2, DNS/IP проверка и direct dial на подтверждённый публичный IP (без DNS rebinding/redirect/proxy), ограничение времени. Для тестов — подставной клиент. 200/201/202 трактуются как принятие сообщения push-сервисом (не доказательство получения браузером). Только 404/410 удаляют старую запись; временная ошибка сохраняет её. Удаление сравнивает текущий record с отправленным, не затирает новые подписки других запросов.

## Подключение

В app.New до Seal вызвать `a.registerPushActions()`, реализовано в internal/app/push_actions.go. GET /push-config возвращает publicKey, POST /push-subscribe принимает форму endpoint, JSON keys, csrf; POST /push-unsubscribe принимает endpoint, csrf. Все маршруты admin-only как в legacy. Config дополнительного поля не требует: каталог рядом с Paths.StateDir.

При фактическом создании нового уведомления вызывающий notification service может сделать `a.pushStore().Notify(ctx, webpush.NewHTTPClient(nil))` в отдельном ограниченном рабочем потоке, только для разрешённых подписок. Пакет намеренно не запускает рассылку сам, не связывает создание подписки с немедленной отправкой и не делает фоновых внешних вызовов. Реальный notification trigger и получение пустого ping на физических устройствах отдельно проверяются при интеграции.

## Тесты

`go test -count=1 -v ./internal/webpush`: 5/5 групп PASS; `go vet ./internal/webpush`: PASS. Проверены совместимый SEC1 key, верификация JWT независимым ECDSA verify, правильный origin/expiry/contact, строгая валидация, file permissions, конкурентная запись, unsubscribe, prune только 404/410, отказ без client, блок локального DNS до dial, повреждённое состояние. Реальных DNS запросов и сетевых соединений не выполнялось: DNS fixture возвращает приватный IP, send fixture возвращает статусы. Не проверено браузерное получение push с действующим FCM/Apple/Mozilla.
