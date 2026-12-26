<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="onyx-panel-white.svg">
    <img src="onyx-panel-graphite.svg" width="340" alt="Onyx Panel">
  </picture>
</p>

<p align="center"><b>Панель управления VPN на своём VPS.</b><br>
VLESS XHTTP + Reality · Hysteria2 · TUIC 5 · AmneziaWG 2.0/3.1 · MTProto · Telegram Web Proxy · OpenFlux · Каскады панелей · Антиреклама</p>

<p align="center">
  <b>Русский</b> · <a href="README.en.md">English</a>
</p>

<p align="center">
  <img alt="Onyx 4.0.0" src="https://img.shields.io/badge/Onyx-4.0.0-0ea5a4?style=flat-square">
  <img alt="Go" src="https://img.shields.io/badge/Go-native%20control%20plane-00ADD8?style=flat-square">
  <img alt="Linux x86_64" src="https://img.shields.io/badge/platform-Linux%20x86__64-475569?style=flat-square">
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-8a97ab?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://pay.cloudtips.ru/p/22326183"><img alt="Поддержать проект" src="https://img.shields.io/badge/%F0%9F%92%9C_%D0%9F%D0%BE%D0%B4%D0%B4%D0%B5%D1%80%D0%B6%D0%B0%D1%82%D1%8C_%D0%BF%D1%80%D0%BE%D0%B5%D0%BA%D1%82-CloudTips-8b5cf6?style=for-the-badge"></a>
</p>

> [!IMPORTANT]
> **Исходники Onyx Panel 4.0.0:** [доступный предварительный выпуск](https://github.com/xCodeOn/Onyx-Panel/releases/tag/v4.0.0-verified). Эксплуатационная установка и миграция 4.0.0 ещё не квалифицированы; текущий установщик разрешает безопасную предварительную проверку и планирование. Существующую рабочую панель не заменяйте этим комплектом. Эксплуатационный выпуск появится в [Releases](https://github.com/xCodeOn/Onyx-Panel/releases) после подготовки подписанных артефактов и проверки на Linux VPS.

## Знакомый Onyx. Новое ядро.

Onyx Panel управляет реальными сетевыми движками через единый интерфейс. Новая архитектура на Go сохраняет оригинальное оформление, русскую и английскую локализацию, структуру данных и предусмотренные сценарии работы с клиентами.

- **Нативное ядро Go:** встроенные ресурсы интерфейса, HTTP-сервис, авторизация, планировщики и конфигурация без зависимости нового ядра от Python.
- **Быстрый интерфейс:** ограниченные кэши, gzip, ETag и оптимизированное обновление данных клиентов.
- **Надёжная архитектура обновлений:** подписанные пакеты, SHA-256, атомарное переключение версии и журнал восстановления.
- **Контроль безопасности:** роли пользователей, TOTP, разграничение токенов, проверка конфигураций и явный отказ при недоступном адаптере.

## Возможности

| Раздел | Возможности интерфейса и портированных модулей |
|---|---|
| Подключения | VLESS XHTTP/Reality, Hysteria2, TUIC 5, AmneziaWG 2.0/3.1, MTProto, Telegram Web Proxy, OpenFlux |
| Клиенты | Профили, ссылки, QR-коды, приглашения, HWID, сроки, квоты, тарифы, лимиты устройств |
| Сеть | Ноды, федерация, каскады, failover, маршрутизация, WARP, DNS и антиреклама |
| Эксплуатация | Бэкапы, предварительный просмотр восстановления, облачные цели, подписанные обновления, диагностика и журнал |
| Безопасность | TOTP, admin/observer, CSRF, отдельные bearer-токены, ограничение частоты, временные owned nft-баны, проверка публичной DNS |
| Интерфейс | Адаптивный тёмный glass UI, PWA, уведомления, палитра команд, настройки и редактор заглушки |

Это перечень возможностей модулей, а не утверждение о готовности всех внешних интеграций к эксплуатации. Реальные сетевые службы используют отдельные адаптеры и двигатели.

## Скриншоты

<p align="center">
  <a href="docs/screenshots/dashboard.png"><img src="docs/screenshots/dashboard.png" width="100%" alt="Onyx Panel — дашборд, ресурсы и трафик"></a>
</p>

<p align="center">
  <a href="docs/screenshots/users.png"><img src="docs/screenshots/users.png" width="49%" alt="Клиенты"></a>
  <a href="docs/screenshots/settings.png"><img src="docs/screenshots/settings.png" width="49%" alt="Настройки"></a>
</p>
<p align="center">
  <a href="docs/screenshots/nodes.png"><img src="docs/screenshots/nodes.png" width="49%" alt="Ноды"></a>
  <a href="docs/screenshots/routing.png"><img src="docs/screenshots/routing.png" width="49%" alt="Маршрутизация"></a>
</p>
<p align="center">
  <a href="docs/screenshots/cascade.png"><img src="docs/screenshots/cascade.png" width="64%" alt="Каскады"></a>
  <a href="docs/screenshots/mobile-dashboard.png"><img src="docs/screenshots/mobile-dashboard.png" width="19%" alt="Мобильный дашборд"></a>
</p>

<p align="center">
  <a href="docs/screenshots/login.png"><img src="docs/screenshots/login.png" width="64%" alt="Экран входа"></a>
  <a href="docs/screenshots/users-mobile.png"><img src="docs/screenshots/users-mobile.png" width="19%" alt="Клиенты на телефоне"></a>
</p>

*Снимки интерфейса с демонстрационными данными; данные клиентов не раскрываются.*

## Производительность

Повторное измерение HTTP на одинаковом Linux-стенде показывает ускорение ядра Go:

| Метрика | Python 3.1.5 | Go |
|---|---:|---:|
| Смешанный сценарий, запросов/с | 233 | 988 |
| Дашборд, запросов/с | 116,3 | 651,3 |
| RSS после старта, МиБ | 43,1 | 22,8 |

Замеры проведены в изолированной среде с синтетическими данными. Это не гарантия такой же скорости на каждом VPS: производительность VPN зависит от оборудования, нагрузки и сетевых движков. [Методика и подробные результаты](docs/http-performance-current-RU.md).

## Установка и обновление

Целевая платформа: Linux x86_64, Ubuntu 22.04/24.04 или Debian 12, работающий systemd, доступ администратора, домен и свободные порты для выбранных протоколов. Подписанные артефакты и доверенный открытый ключ необходимы для безопасной эксплуатации.

**Быстрая проверка одной командой прямо с GitHub (не установка):** на Linux x86_64 с уже установленным Go 1.24+ выполните:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/xCodeOn/Onyx-Panel/main/install.sh) --preflight
```

Команда загружает только проверенный исходный выпуск, выполняет диагностику и не устанавливает либо не останавливает службы. Для проверки локальной копии скрипта: `bash install.sh --preflight`.

Новый корневой `install.sh` проверяет SHA-256 закреплённого публичного исходного ZIP, собирает проверочный инструмент из `vendor` и запускает только диагностику. Для автономной проверки текущего дерева: `bash scripts/install-update-build.sh && bash scripts/install.sh --preflight`.

Команда только инвентаризирует систему, ничего не устанавливает и не останавливает. Инструкция с эксплуатационной командой появится в стабильном релизе после квалификации.

### Как будет выполняться безопасный переход

1. Создать проверенный независимый бэкап, сохранить конфигурацию и ключи в защищённом месте.
2. Получить подписанный пакет, сверить контрольные суммы и независимо доверенный открытый ключ.
3. Проверить план новой установки или миграции: `--plan-fresh`, `--plan-migration` или `--plan-update` (в зависимости от состояния системы).
4. После квалификации точного пакета выполнить инструкцию из стабильного релиза; проверить сохранность клиентов, запуск служб и готовность отката.

План не меняет службы и не заменяет живую проверку. [Подробности установки](docs/update-INSTALL-RU.md) · [Архитектура обновлений](docs/update-ARCHITECTURE-RU.md).

## Разработка и документация

Для локальной разработки с Go 1.24+:

```bash
go test ./...
go test -race ./...
go vet ./...
bash scripts/install-update-build.sh
```

Зависимости находятся в `vendor`. Используйте изолированный каталог состояния и демонстрационные данные вместо рабочей панели.

- [Статус квалификации выпуска](docs/RELEASE-QUALIFICATION-RU.md) и [архитектурные заметки](docs/RELEASE-4.0.0-DRAFT.md).
- [Модули протоколов](docs/protocols-parity.md), [авторизация](docs/auth-migration.md), [резервные копии](docs/durable-restore-RU.md), [федерация](docs/federation-migration.md).
- [Все выпуски](https://github.com/xCodeOn/Onyx-Panel/releases) · [Сообщить об ошибке](https://github.com/xCodeOn/Onyx-Panel/issues/new/choose).
- Храните адрес панели, ключи клиентов, подписки и бэкапы в защищённом месте. Внешние провайдеры и движки имеют собственные условия использования; см. [обзор распространения компонентов](docs/THIRD-PARTY-RELEASE-REVIEW.md).

## Поддержать проект

Панель бесплатна и пишется в свободное время. Если она вам полезна — звезда и донат лучшее спасибо:

<p align="center">
  <a href="https://pay.cloudtips.ru/p/22326183"><img alt="Поддержать проект" src="https://img.shields.io/badge/%F0%9F%92%9C_%D0%9F%D0%BE%D0%B4%D0%B4%D0%B5%D1%80%D0%B6%D0%B0%D1%82%D1%8C_%D0%BF%D1%80%D0%BE%D0%B5%D0%BA%D1%82-CloudTips-8b5cf6?style=for-the-badge"></a>
</p>

## Лицензия

MIT. Подробности — в [LICENSE](LICENSE).
