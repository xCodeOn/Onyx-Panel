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
  <img alt="4.0.0 candidate" src="https://img.shields.io/badge/4.0.0-candidate-0ea5a4?style=flat-square">
  <img alt="Go" src="https://img.shields.io/badge/Go-native%20control%20plane-00ADD8?style=flat-square">
  <img alt="Production gate" src="https://img.shields.io/badge/production-gate%20closed-d97706?style=flat-square">
  <a href="LICENSE"><img alt="MIT" src="https://img.shields.io/badge/license-MIT-8a97ab?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://pay.cloudtips.ru/p/22326183"><img alt="Support the project" src="https://img.shields.io/badge/%E2%9D%A4%EF%B8%8F_Support_the_project-CloudTips-8b5cf6?style=for-the-badge"></a>
</p>

> [!IMPORTANT]
> **Onyx Panel 4.0.0 is a release candidate, not a stable release.** The new Go control plane retains the 3.1.5 design and data format. Live installation and migration remain gated until the exact build is independently qualified. Do not replace an existing 3.1.5 installation with this source snapshot.

## Familiar Onyx. A new engine.

Onyx still manages separate, real network engines rather than simulating their operation. Go handles HTTP, authentication, state, configuration, transactions, monitoring and update preparation. The original interface is retained: CSS, JavaScript, fonts, icons, dark styling and Russian/English localization.

| Change | Why it matters |
|---|---|
| Native Go control plane and embedded assets | Lower startup and serving overhead; no Python runtime required by the new control plane |
| Bounded caches, gzip, ETag and efficient rendering | Faster dashboard and client updates without weakening authorization |
| Signed immutable releases | Ed25519 and SHA-256 verification, reuse of unchanged files, atomic selection, rollback journal |
| Explicit system adapters | Typed commands, persistent state, verified outcomes, fail-closed missing backends |
| Compatible data and APIs | Sessions, client records, subscriptions, quotas, tokens and archives; original schemas and route inventory |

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

[Sign-in screen](docs/screenshots/login.png) · [Mobile clients](docs/screenshots/users-mobile.png) · [Latest UI qualification report (Russian)](docs/ui-controls-qualification-RU.md)

*Actual Go app screenshots in an isolated Chromium test environment with synthetic clients, metrics and status records. The version shown is 4.0.0-go-dev, not a signed production build or evidence of live service operation.*

## Functionality

| Area | Original Onyx features retained in the interface and ported to native modules |
|---|---|
| Connections | VLESS XHTTP/Reality, Hysteria2, TUIC 5, AmneziaWG 2.0/3.1, MTProto, Telegram Web Proxy, OpenFlux |
| Clients and subscriptions | Profiles, links, QR codes, invitations, HWID, expiry, quotas, plans, device limits |
| Networking | Nodes, federation, cascades, failover, routing rules, WARP, DNS and adblock |
| Operations | Backups, restore preview, cloud destinations, signed updates, diagnostics, logs |
| Security | TOTP, admin/observer, CSRF, distinct bearer tokens, rate limits, temporary owned nft bans, public DNS validation |
| Interface | Original responsive glass UI, PWA, notification bell, command palette, settings and landing editor |

This is a module inventory, not a claim of 100% live VPS parity. Operations requiring an actual adapter do not report success merely because a route or button exists.

## Performance

Latest repeated HTTP A/B comparison of Python 3.1.5 and Go on the same Linux test host: **3,640 measured HTTP requests, zero errors**. With 12 new simultaneous connections and gzip:

| Route | Python, req/s | Go, req/s | Ratio |
|---|---:|---:|---:|
| Dashboard | 116.3 | 651.3 | 5.60× |
| Dashboard data | 114.8 | 913.8 | 7.96× |
| Users | 50.2 | 214.7 | 4.27× |
| Clients state | 113.3 | 3,317.0 | 29.27× |
| CSS | 108.8 | 1,590.1 | 14.61× |

- Startup RSS dropped from 43.1 to 22.8 MiB. Full-scenario peak RSS increased from 72.4 to 90.4 MiB: Go does not always use less memory under load.
- Repeated mixed load: 4,800 requests, zero errors; 233 to 988 req/s (4.24×), median batch p95 86.89 to 22.53 ms. This short soak does not establish leak-free long-term production operation.
- 19,980 measured requests across GC settings, zero errors. Default Go settings retained the best heavy-page throughput; optional GOGC=70 reduces peak memory with a speed trade-off. The scrypt cost was unchanged.
- Separate cache optimization: 3,600 requests without errors, single-connection gzip p50 0.595 to 0.160 ms (3.72×), identical JSON.
- All 147 baseline inventory requests completed; 50 required external runtime actions correctly returned 503 without adapters. This is **not** 147 fully qualified production functions.
- 1,017 UI control instances compared structurally; 300 selected browser actions and 70/70 responsive Go renders. Fixed inherited horizontal overflow at 320 px.

[Current HTTP/GC report (RU)](docs/http-performance-current-RU.md) · [Initial A/B benchmark](docs/http-performance-RU.md) · [Targeted cache benchmark](docs/client-state-cache-RU.md) · [Route audit](docs/feature-coverage-audit-RU.md)

## Installation and updates

> [!WARNING]
> This snapshot supports local preflight and planning, not live deployment. Do not migrate a running VPS until the qualified 4.0.0 release and its signed approval have been published.

The future release targets Linux x86_64 (Ubuntu 22.04/24.04, Debian 12), with separately verified network engine binaries and a trusted Ed25519 key. The platform, domain, ports and existing state need qualification; the current candidate does not open the production gate.

**Check a local source bundle:** build the independent updater on a developer machine with Go 1.24+:

```bash
bash scripts/install-update-build.sh
bash scripts/install.sh --help
bash scripts/install.sh --preflight
```

Preflight only reads local inventory, without installing anything or stopping services. To inspect a separately prepared signed offline package:

```bash
bash scripts/install.sh --plan-migration \
  --package /absolute/path/to/offline-release \
  --public-key /trusted/onyx.pub
```

Use `--plan-fresh` for fresh installations, `--plan-migration` for 3.1.5, or `--plan-update` for an active signed Go release. Obtain the public key from an independently trusted source; the private key is not part of the package. A plan does not mutate services or prove a successful migration.

Before a future upgrade, create an independent verified backup, verify all artifact checksums and the exact signed qualification, and confirm the rollback procedure. Do not bypass the production gate. The final installer, filenames and checksums will appear in the release after qualification.

[Full installation guide (Russian)](docs/update-INSTALL-RU.md) · [Update architecture](docs/update-ARCHITECTURE-RU.md) · [4.0.0 draft release notes](docs/RELEASE-4.0.0-DRAFT.md)

## Development

```bash
go test ./...
go test -race ./...
go vet ./...
mkdir -p bin
go build -trimpath -o bin/onyx-panel ./cmd/onyx-panel
go build -trimpath -o bin/onyx-updater ./cmd/onyx-updater
go build -trimpath -o bin/onyx-helper ./cmd/onyx-helper
```

Go dependencies are vendored; development tests use Go 1.26.12. The development executable requires an isolated state directory. Never point it at a live installation or use real client records as fixtures.

## Security and documentation

- [Frozen 3.1.5 baseline](docs/parity-baseline.md): route contracts, roles and background jobs.
- [Authentication](docs/auth-migration.md), [notification security](docs/notifications-security.md), [durable restore](docs/durable-restore-RU.md).
- [Protocol modules](docs/protocols-parity.md), [federation](docs/federation-migration.md), [perimeter workflows](docs/defense-failover-workers.md).
- [Releases](https://github.com/xCodeOn/Onyx-Panel/releases) and [report an issue](https://github.com/xCodeOn/Onyx-Panel/issues/new/choose).
- The inherited honeypot port 8081 conflicts with the private relay admin endpoint. It is not relocated automatically: enabling requires an independently approved free port, and actual listener state is confirmed by its background task.
- Keep panel URLs, client links, subscription keys and tokens secret. Backups contain credentials and need protection. External engines and providers have their own licensing and live qualification requirements.

## Support the project

The panel is free and developed in spare time. If it is useful to you, a star and a donation are the best thanks:

<p align="center">
  <a href="https://pay.cloudtips.ru/p/22326183"><img alt="Support the project" src="https://img.shields.io/badge/%E2%9D%A4%EF%B8%8F_Support_the_project-CloudTips-8b5cf6?style=for-the-badge"></a>
</p>

## License

MIT. See [LICENSE](LICENSE) for details.
