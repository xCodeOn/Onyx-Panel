<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="onyx-panel-white.svg">
    <img src="onyx-panel-graphite.svg" width="340" alt="Onyx Panel">
  </picture>
</p>

<p align="center"><b>Self-hosted VPN control panel for your VPS.</b><br>
VLESS XHTTP + Reality · Hysteria2 · TUIC 5 · AmneziaWG 2.0/3.1 · MTProto · Telegram Web Proxy · OpenFlux · Panel cascades · Adblock</p>

<p align="center">
  <a href="README.md">Русский</a> · <b>English</b>
</p>

<p align="center">
  <img alt="Onyx 4.0.0" src="https://img.shields.io/badge/Onyx-4.0.0-0ea5a4?style=flat-square">
  <img alt="Go" src="https://img.shields.io/badge/Go-native%20control%20plane-00ADD8?style=flat-square">
  <img alt="Linux x86_64" src="https://img.shields.io/badge/platform-Linux%20x86__64-475569?style=flat-square">
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-8a97ab?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://pay.cloudtips.ru/p/22326183"><img alt="Support the project" src="https://img.shields.io/badge/%E2%9D%A4%EF%B8%8F_Support_the_project-CloudTips-8b5cf6?style=for-the-badge"></a>
</p>

> [!IMPORTANT]
> **Onyx Panel 4.0.0 source:** [available preview release](https://github.com/xCodeOn/Onyx-Panel/releases/tag/v4.0.0-verified). Live installation and migration of 4.0.0 have not yet been qualified; the current installer supports safe preflight and planning only. Do not replace an existing live installation with this bundle. The stable release will appear in [Releases](https://github.com/xCodeOn/Onyx-Panel/releases) after signed artifacts and Linux VPS qualification are ready.

## Familiar Onyx. A new engine.

Onyx Panel manages real network engines through one interface. The Go architecture preserves the original design, Russian and English localization, data structures, and intended client workflows.

- **Native Go control plane:** embedded UI assets, HTTP service, authentication, schedulers and configuration without a Python runtime requirement for the new engine.
- **Responsive interface:** bounded caches, gzip, ETag and efficient client-state updates.
- **Reliable update architecture:** signed packages, SHA-256 checks, atomic version selection and a recovery journal.
- **Security controls:** account roles, TOTP, separated tokens, configuration validation and explicit failure when a required adapter is unavailable.

## Features

| Area | Interface and ported module capabilities |
|---|---|
| Connections | VLESS XHTTP/Reality, Hysteria2, TUIC 5, AmneziaWG 2.0/3.1, MTProto, Telegram Web Proxy, OpenFlux |
| Clients | Profiles, links, QR codes, invitations, HWID, expiry, quotas, plans, device limits |
| Networking | Nodes, federation, cascades, failover, routing, WARP, DNS and adblock |
| Operations | Backups, restore preview, cloud destinations, signed updates, diagnostics and logs |
| Security | TOTP, admin/observer, CSRF, distinct bearer tokens, rate limits, temporary owned nft bans, public DNS validation |
| Interface | Responsive dark glass UI, PWA, notifications, command palette, settings and landing editor |

This is a map of module capabilities, not a claim that every external integration is production-ready. Real network services use explicit adapters and engines.

## Screenshots

<p align="center">
  <a href="docs/screenshots/dashboard.png"><img src="docs/screenshots/dashboard.png" width="100%" alt="Onyx Panel — dashboard, resources and traffic"></a>
</p>
<p align="center">
  <a href="docs/screenshots/users.png"><img src="docs/screenshots/users.png" width="49%" alt="Clients"></a>
  <a href="docs/screenshots/settings.png"><img src="docs/screenshots/settings.png" width="49%" alt="Settings"></a>
</p>
<p align="center">
  <a href="docs/screenshots/nodes.png"><img src="docs/screenshots/nodes.png" width="49%" alt="Nodes"></a>
  <a href="docs/screenshots/routing.png"><img src="docs/screenshots/routing.png" width="49%" alt="Routing"></a>
</p>
<p align="center">
  <a href="docs/screenshots/cascade.png"><img src="docs/screenshots/cascade.png" width="64%" alt="Cascades"></a>
  <a href="docs/screenshots/mobile-dashboard.png"><img src="docs/screenshots/mobile-dashboard.png" width="19%" alt="Mobile dashboard"></a>
</p>

<p align="center">
  <a href="docs/screenshots/login.png"><img src="docs/screenshots/login.png" width="64%" alt="Sign-in screen"></a>
  <a href="docs/screenshots/users-mobile.png"><img src="docs/screenshots/users-mobile.png" width="19%" alt="Mobile clients"></a>
</p>

*Interface screenshots use demonstration data; no real client records are disclosed.*

## Performance

Repeated HTTP measurements on the same Linux test host show faster serving with the Go engine:

| Metric | Python 3.1.5 | Go |
|---|---:|---:|
| Mixed workload, requests/s | 233 | 988 |
| Dashboard, requests/s | 116.3 | 651.3 |
| Startup RSS, MiB | 43.1 | 22.8 |

The measurements used an isolated environment with synthetic data. They are not a promise of identical speed on every VPS: VPN performance depends on hardware, load and network engines. [Methodology and full results](docs/http-performance-current-RU.md).

## Installation and updates

Target platform: Linux x86_64, Ubuntu 22.04/24.04 or Debian 12, working systemd, administrator access, a domain and available ports for selected protocols. Signed artifacts and an independently trusted public key are required for live deployment.

**One-command inspection directly from GitHub (not installation):** on Linux x86_64 with Go 1.24+ already installed:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/xCodeOn/Onyx-Panel/main/install.sh) --preflight
```

This downloads the pinned source release and runs diagnostics without installing or stopping services. To run a verified local copy: `bash install.sh --preflight`.

The root `install.sh` verifies the pinned public source ZIP SHA-256, builds the inspection tool from vendored dependencies, and runs read-only diagnostics. To check the current tree entirely offline: `bash scripts/install-update-build.sh && bash scripts/install.sh --preflight`.

Preflight only reads local inventory; it neither installs software nor stops services. The live installation command will be included in the stable release after qualification.

### Planned safe upgrade workflow

1. Create a verified independent backup; preserve configuration and keys in protected storage.
2. Obtain the signed package, verify artifact checksums and obtain the independently trusted public key.
3. Review the installation or migration plan: `--plan-fresh`, `--plan-migration` or `--plan-update`, according to the existing system.
4. Once the exact package has been qualified, follow the stable release instructions; confirm that clients are preserved, services start correctly and rollback is ready.

Planning does not mutate services or replace live verification. [Detailed installer guide](docs/update-INSTALL-RU.md) · [Update architecture](docs/update-ARCHITECTURE-RU.md).

## Development and documentation

Local development with Go 1.24+:

```bash
go test ./...
go test -race ./...
go vet ./...
bash scripts/install-update-build.sh
```

Dependencies are included in `vendor`. Use an isolated state directory and demonstration data instead of a live panel.

- [Release qualification status](docs/RELEASE-QUALIFICATION-RU.md) and [architecture notes](docs/RELEASE-4.0.0-DRAFT.md).
- [Protocol modules](docs/protocols-parity.md), [authentication](docs/auth-migration.md), [backups](docs/durable-restore-RU.md), [federation](docs/federation-migration.md).
- [All releases](https://github.com/xCodeOn/Onyx-Panel/releases) · [Report an issue](https://github.com/xCodeOn/Onyx-Panel/issues/new/choose).
- Protect panel URLs, client keys, subscriptions and backups. External providers and engines have their own terms of use; see [component distribution review](docs/THIRD-PARTY-RELEASE-REVIEW.md).

## Support the project

The panel is free and developed in spare time. If it is useful to you, a star and a donation are the best thanks:

<p align="center">
  <a href="https://pay.cloudtips.ru/p/22326183"><img alt="Support the project" src="https://img.shields.io/badge/%E2%9D%A4%EF%B8%8F_Support_the_project-CloudTips-8b5cf6?style=for-the-badge"></a>
</p>

## License

MIT. See [LICENSE](LICENSE) for details.
