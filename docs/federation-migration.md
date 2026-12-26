# Федерация профилей Onyx-Panel

Нативные методы `engine.FixtureManager` SyncFederation, DeleteFederation, PurgeFederation портируют onyx-panelctl: внешняя идентификация hex 32–64, VLESS и Hysteria2, имя «location · protocol», UUID v4 и ID 16 hex, порты 443/8443. Повторный sync сохраняет ID/secret, повторно включает профиль и обновляет имя, удаляет только отсутствующие протоколы данной федерации; удаление/очистка не затрагивают обычные локальные профили и подписки. Чистый draft отказывается от повреждённых/дублированных ownership records; до 256 федеративных профилей для новых добавлений. Все операции используют общий lock порядка Data→Users и подтверждённый runtime journal; компенсирующая перегенерация не применяется поверх подтверждённого rollback.

## Внешний адаптер

```go
reg := nodes.NewRegistry(filepath.Join(paths.StateDir, "nodes.json"), nodes.NewClient(nil,nil))
remote := engine.RemoteFederation{Registry: reg, UsersPath: paths.Users, Domain: domain}
cfg := app.Config{Clients: manager,
    NodeActions: &app.NodeActions{Registry: reg, Federation: manager},
    RemoteLinks: remote.Links, RemoteCleanup: remote.Cleanup,
    // Existing Paths/Root/Prefix/Domain/etc.
}
```

FederationIdentity = SHA256(domain + ":" + subscriptionID + ":" + deviceID), точно как legacy. NodeRevision = SHA256 полного сериализованного registry record; только digest, не ключ ноды. Remote adapter загружает текущий ID/revision до и после вызова, отклоняет отключённую или изменённую ноду, сверяет каждый ответ по протоколу/ID/URI и не выдаёт stale receipt. Перед и после sync дополнительно проверяет существование активной подписки, устройства и локальных профилей под UsersPath. Sync и cleanup одной внешней идентичности сериализуются через bounded striped gates, чтобы удаление после локального revoke не было обойдёно отложенным sync. Действительная HTTPS/DNS/TLS защита — существующий nodes.Client, в тестах подставной transport.

## Отзыв и долговременная очистка

Прямые операции изменения, отключения, ротации, удаления и revoke используют `MutateSubscriptionGuarded`: точный предыдущий снимок хранится/проверяется в той же транзакции реестра, в которой выдаются HWID профили. До мутации сохраняется cleanup intent в приватный federation-cleanup.json: только subscription ID, digest, внешние хеши, node ID/revision (без секретов). После локального commit кеш publicsub инвалидируется, удаление ограничено 30 сек. Если удалённая сторона не подтвердила отзыв, HTTP 503 с local_applied/remote_cleanup_complete=false; intent сохраняется для фонового повтора, не выдаётся ложный успех. Фоновая очистка повторяет подтверждаемые остатки. Изменённый/исчезнувший node record не используется автоматически со старыми credentials; задачу нужно разрешить оператору.

При автоматическом expiry/quota disable локальный доступ отзывается даже при отсутствующем RemoteCleanup, но удалённая часть остаётся pending, worker получает ошибку. Отдельный optional traffic_collect hook: первая задержка 10 с, интервал 30 с, таймаут 25 с; без callback не добавляется.

## Проверки и ограничения

- 4 группы engine: legacy + typed native fixture lifecycle, exact rollback, неразглашение/invalid markers, remote revision + link validation.
- App: не допускает мутацию без требуемого remote adapter в интерактивном режиме, частичный отказ сохраняет intent и повтор удаляет его, expiry прекращает локальный доступ с pending remote. Workers optional traffic schedule.
- Реальные удалённые ноды, TLS сертификаты и runtime services не трогались. Не подтверждена производственная интеграция всей очереди после рестарта с настоящими нодами. Удаление/смена ноды параллельно мутации может потребовать операторской сверки; очередь не должна считать неизвестную удалённую конфигурацию успешно отозванной. Нативный Controller/FixtureManager требует реального доверенного runtime apply адаптера, а не лишь подставного тестового runner.
