# Защита периметра и автоматический failover

Нативные workflows internal/workers/perimeter.go, failover.go сохраняют legacy опросы 30/90 секунд через уже существующий HostJobs runner. Все реальные эффекты требуют явно предоставленного адаптера; без него задача недоступна, а не «успешна».

## Defense

Создать workers.DefenseWorkflow{Paths: paths, Controller: perimeterController}; передать Job() в deps.HostJobs["defense_worker"].

PerimeterController:
- SetListener(ctx,enabled,port) → фактическое состояние защищённого decoy listener; 8081 по умолчанию, при сбое не выставляется подтверждённый running.
- Events(ctx,after,max) → реальные наблюдения с упорядоченным durable sequence, не более 512 за poll, первые ≤512 байт, точный peer/port/time. Адаптер должен поддерживать безопасный replay до сохранения cursor.
- BanOwned(ctx,securitypolicy.BanRule) → подтверждённое, идемпотентное добавление host IP в собственный inet onyx_panel ban4/ban6 с фиксированным timeout 24ч. Никаких произвольных команд, другого набора или вечного бана.

Управление listener соответствует bypass.honeypot. Журнал legacy data.json.defense хранит до 200 событий за час, не чаще одного события в минуту для IP среди последних 20 записей; сигнатуры SSH/HTTP/TLS/... без содержимого пакетов. Три подтверждённых наблюдения в 300 сек формируют durable pending intent (старое ядро объявляло окно 300 сек, но счётчик фактически не учитывал окно; здесь оно применяется). Cursor, hits, pending, banned_until, confirmed_bans сохранены вместе с журналом в defense.runtime, 4096 IP на таблицу, не более 32 попыток бана за tick. Только подтверждённый BanOwned увеличивает счётчик; отказ остаётся pending, повтор не продлевает успешно подтверждённый бан. Просроченный pending старше 300 сек не исполняется. При выключении прекращается listener и создание новых банов; ранее выданные временные bans истекают сами. Низкоуровневый listener должен быть подключён к реальному хосту отдельно; fixture этого не утверждает.

## Failover

Создать workers.FailoverWorkflow{Paths: paths, Controller: controller, Notify: notification}; передать Job() в deps.HostJobs["failover_worker"]. Либо существующий app.NetworkController + NetworkProber: a.FailoverJob(notification).

Контроллер Snapshot возвращает точную включённость и список каскадов, Probe — реальный результат проверки, RecordCheck — CAS сохранение last_check, Switch — единая runtime транзакция с проверкой предыдущей конфигурации и обеих ролей. App bridge использует тот же NetworkController.ApplyNetwork, что и UI, и непосредственно typed NetworkProber, отличая отрицательный реальный check от отсутствия probe.

Сохраняются legacy правила: только первый включённый mode=all (per-user остаётся ручным); два последовательных подтверждённых отказа; первый выключенный mode=all как standby, никакого авто-возврата. Успешная или недоступная проверка очищает счётчик последовательных подтверждённых отказов; конфигурационная ревизия не включает last_check/speed/pending. Результаты и счётчик хранятся в приватном failover-runtime.json. Не записывать raw ссылку/ключ/ошибку внешнего провайдера в журнал. При отказе runtime apply переход не считается подтверждённым, счётчик остаётся для повторной попытки. После commit отдельный Snapshot доказывает старый-off/новый-on, и только после сохранения receipt выполняется опциональный Notify. Внешняя отправка уведомлений отсутствует в тестах.

## Проверки

4/4 групп workers fixture PASS и go vet ./internal/workers PASS:
- durable cursor и pending, отказ бана, replay после восстановления, журнал, не повторять confirmed ban, выключение;
- просроченный pending и неподтверждённый listener;
- 2 отказа, первый standby, no failback, per-user untouched;
- недоступность probe не считается отказом, failed apply/no-op receipt и смена config не отправляют Notify.
App integration fixture PASS: негативный probe, отказ runtime, последующий успешный atomic route switch и безопасный last_check. Реальные ноды, сокеты, команды nft и Telegram не выполнялись.

## Owned nft ban adapter

platform.OwnedBanController{Root,Commands} реализует BanOwned для workers.PerimeterAdapter{Listener: actualListener, Bans: ownedBan}. Использует только фиксированные операции: terse list текущей inet onyx_panel, get ровно одного host IP, create ровно одного timed element в ban4 или ban6 и повторный get. Перед созданием проверяет типы наборов, dynamic/timeout flags, 24ч default и фактические правила drop в начале input chain. Существующий timed элемент не модифицируется; неизвестный/постоянный элемент отвергается, а конкурентный create не заменяет значение. Ни flush, ни delete, ни изменение цепочки/таблицы не разрешены этой веткой allowlist. После create требуется подтверждение существования элемента с положительным сроком ≤24ч. Проверки основаны на синтаксисе get/create element и terse listing официального nft manpage: https://www.netfilter.org/projects/nftables/manpage.html.

3/3 mocked platform groups PASS: одна timed вставка и идемпотентность, отказ при неверных flags/timeout/приоритете, сохранение администраторских правил, отказ при неверном IP/set/timeout и отсутствии подтверждения. go vet ./internal/platform PASS. Реальный nft отсутствует в тестовом окружении; output fixtures не заменяют реальный Linux smoke test.

## Слушатель периметра и монитор доступности

`workers.SocketListener` принимает один явно разрешённый адрес (литерал IPv4/IPv6) и порт 1024–65535. Функция Authorize должна проверять реальное разрешение runtime, в preview не подключается. Отдельная семья tcp4/tcp6, сверка фактического адреса слушателя; на соединение максимум 512 байт и 1.5 секунды, без ответа. Хранится не сетевой payload, а только безопасный фиксированный префикс классификации. Кольцо максимум 2048 наблюдений, durable резерв последовательностей в отдельном приватном JSON (перезапуск не повторяет номера; потеря ещё не записанных в журнал событий возможна при аварии). Файл последовательности сохранять вместе с состоянием; Close при завершении сервиса. Не запускает реальный слушатель при создании структуры. Тесты используют fake listener/net.Pipe.

`workers.CensorWorkflow`: старт через 3 минуты, далее 6 часов, до 16 явно утверждённых целей. `NativeNetworkProber.ProbeCensor` проверяет только собственный настроенный домен, резолвит публичные адреса, закрепляет адрес подключения, TLS проверяет цепочку сертификата; TCP/TLS таймаут/ошибка **не** означает цензуру. Не отправляет HTTP-запрос и не передаёт ключи. История 200, запись результатов/настроек с CAS, уведомления только при переходе известного статуса. Для подтверждённого blocked нужен отдельный фактический источник доказательств, текущий локальный prober такого вердикта не выдаёт. Локальная доступность не гарантирует доступность из другого региона. Физические входящие подключения и реальные удалённые проверки не запускались.

## Составление будущего квалифицированного runtime

`app.QualifiedWorkerFactory(app.QualifiedWorkerOptions{Permit, Commands, Certificate, Resolver, DecoyAddress, DecoyPort, CensorTargets})` возвращает factory для `FixtureComposition.WorkerFactory`. Входящий permit должен совпадать с конкретным qualifiedNetworkProbe, приложением и platform.LinuxExecutor. Закрытый production gate возвращает ошибку прежде любого доступа к приложению/диску/сети. Разрешённый future-construct не запускает worker сам; каждый job повторно проверяет capability и service lifetime. При отмене lifetime закрывается listener.

Подключаются реальные задачи heal_caddy_route, cert_watch, unbound_worker, adblock_worker, defense_worker (SocketListener + OwnedBanController), censor_worker (явно разрешённые собственные адреса), failover_worker (проверенный NetworkProber/атомарный контроллер), traffic_collect (TrafficCollector с текущим TUIC stats address). Censor/failover/defense используют локальный колокольчик и только явно настроенный Telegram по известному событию; CertWatch получает тот же Bell/Telegram. Отсутствие любой требуемой привязки — ошибка, не фиктивный успех. Остальные общие jobs (expiry, limits, notifications, backup, metrics, OpenFlux, federation) составляются основным NativeWorkers и отдельными runtime зависимостями. WARP-периодический check остаётся отдельной опциональной возможностью; квалификация реальных TLS/портов, источников метрик и состояния nft требует независимого исполнения после разрешения production gate.

## Смена состояния ханипота и конфликт исходного порта

Квалифицированное составление получает исходный legacy `defense.port` и повторно сверяет значение с сохранённым состоянием до регистрации worker. Только контроллер с реальным worker устанавливает `FixtureNetwork.DefensePort`. При сохранении переключателя проверяются утверждённый порт, зарезервированные сервисные порты, API-адреса Xray/TUIC, Reality/hopping и порты backend/stats всех известных профилей. Для нового конфигурационного конфликта при активном ханипоте операция отклоняется. Desired-state и receipt `defense.runtime.status=pending`, `running_known=false` записываются вместе с конфигурацией. Ответ UI явно не обещает работающий сокет до проверки фоновым процессом.

До привязки и при последующих проверках listener сверяет конфигурацию под блокировками Network/Data/Users; конфликт или изменение утверждённого порта закрывает старый listener. Фактическое отсутствие занятого порта подтверждает исключительно успешный bind. Состояние после проверки: running/disabled либо unconfirmed. Открытие нового входящего порта, смена порта и изменение стороннего firewall автоматически не производятся.

**Унаследованная проблема 3.1.5:** значение по умолчанию 8081 совпадает с приватным relay admin 127.0.0.1:8081 и защищёнными базовым firewall портами. Оно сохраняется при миграции; handler не разрешает включение на этом порту, даже если внешняя сеть выглядит свободной. Имеющаяся настройка может быть выключена. Отдельная утверждённая конфигурация свободного decoy порта должна быть предоставлена администратором и независимо проверена перед включением; панель не переселяет её скрытно. Отдельного редактора порта в исходной UI 3.1.5 нет. Реальный root listener и правило внешней доступности этого порта ещё требуют live-квалификации.
