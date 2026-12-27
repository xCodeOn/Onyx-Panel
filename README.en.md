<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="onyx-panel-white.svg">
    <img src="onyx-panel-graphite.svg" width="360" alt="Onyx Panel">
  </picture>
</p>

<h1 align="center">Onyx Panel 4.0.2 · Go Edition</h1>
<p align="center"><b>One panel. Your VPS. Your rules.</b><br>
Manage VPN connections, clients, subscriptions and network infrastructure<br>
with a familiar interface and a new native Go engine.</p>

<p align="center">
  <a href="README.md">Русский</a> · <b>English</b> ·
  <a href="https://github.com/xCodeOn/Onyx-Panel/releases">Releases</a> ·
  <a href="https://github.com/xCodeOn/Onyx-Panel/issues">Report an issue</a>
</p>

<p align="center">
  <img alt="Onyx 4.0.2" src="https://img.shields.io/badge/Onyx-4.0.2-0ea5a4?style=flat-square">
  <img alt="Go" src="https://img.shields.io/badge/engine-native%20Go-00ADD8?style=flat-square">
  <img alt="Linux AMD64" src="https://img.shields.io/badge/platform-Linux%20AMD64-475569?style=flat-square">
  <a href="LICENSE"><img alt="First-party MIT license" src="https://img.shields.io/badge/source-MIT-8a97ab?style=flat-square"></a>
</p>

<p align="center">
  <a href="https://pay.cloudtips.ru/p/22326183"><img alt="Support the project" src="https://img.shields.io/badge/%E2%9D%A4%EF%B8%8F_Support_the_project-CloudTips-8b5cf6?style=for-the-badge"></a>
</p>

> [!IMPORTANT]
> **Current status: 4.0.2 adds the existing legacy panel update-button bridge.** A one-time owner-controlled SSH setup on exact 3.1.5 is required, then the authenticated panel starts the exact locally signed and host-accepted migration. The regular build retains the independent production gate; untouched legacy GitHub polling and fresh installation remain separate. [Bridge guide (Russian)](docs/OPERATOR-BRIDGE-4.0.2-RU.md).

## Familiar Onyx. A new engine.

Version 4.0.2 builds on the move of the control plane to Go while preserving the original design, Russian and English localization and intended client workflows.

- **Native control plane:** HTTP, authentication, schedules, configuration and interface assets without Python in the new engine.
- **Responsive interface:** bounded caches, ETag, gzip and efficient client-state updates.
- **Signed updates:** SHA-256 checks, atomic version selection, transaction journals and rollback mechanisms.
- **Independent WEB relay:** a first-party Go implementation, with the historical third-party relay source and binary excluded from the new distribution contract.
- **Security:** account roles and TOTP, separate tokens, configuration validation and explicit rejection of unqualified operations.

## Screenshots

<p align="center">
  <a href="docs/screenshots/dashboard.png"><img src="docs/screenshots/dashboard.png" width="100%" alt="Onyx Panel dashboard, resources and traffic"></a>
</p>
<p align="center">
  <a href="docs/screenshots/users.png"><img src="docs/screenshots/users.png" width="49%" alt="Client management"></a>
  <a href="docs/screenshots/settings.png"><img src="docs/screenshots/settings.png" width="49%" alt="Panel settings"></a>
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

*Screenshots of the actual Go interface in an isolated environment with synthetic test records, not a connected live VPS. [Screenshot provenance](docs/screenshots/README.md).*

## Features

| Area | Interface and ported module capabilities |
|:--|:--|
| Connections | VLESS XHTTP/Reality, Hysteria2, TUIC 5, AmneziaWG 2.0/3.1, MTProto, Telegram WEB, OpenFlux |
| Clients | Profiles, links, QR codes, invitations, HWID, expiry, quotas, plans, device limits |
| Networking | Nodes, federation, cascades, failover, routing, WARP, DNS and adblock |
| Operations | Backups, restore preview, cloud destinations, signed updates, diagnostics and audit |
| Security | TOTP, admin/observer, CSRF, distinct bearer tokens, rate limits, managed temporary nft bans |
| Interface | Responsive dark glass UI, PWA, notifications, command palette and public-page editor |

This table describes module capabilities, not a claim that every external integration is production-qualified. Separate network engines implement the actual protocols.

## Telegram WEB: a first-party Go relay

The independent `onyx-web-relay` follows the published functional protocol. It forwards to the existing isolated loopback MTProxy backends, rather than replacing them or exposing profile secrets to the operator website.

| Carrier | Implementation |
|:--|:--|
| HTTPS | Serialized uploads and parallel long polling with acknowledgements and retries |
| HTTPS lanes | Independent logical-stream queues and counters |
| WebSocket | One multiplexed carrier |
| WebSocket lanes | One carrier per stream with lane-specific failure isolation |

- Retains the familiar link format, separate profiles, backend mapping and traffic accounting.
- The browser bridge supports native WebView and browser MessagePort boundaries. Both have been exercised in isolated tests.
- Session counts, queues, frame sizes and waiting times are bounded. Invalid credentials and malformed frames are rejected.
- The public website remains separate from the transport API. The page editor refreshes a verified site snapshot without restarting active relay sessions.

[Functional specification](docs/WEB-RELAY-FUNCTIONAL-SPEC.md) · [WEB test evidence](docs/WEB-RELAY-QA-RU.md) · [Packaging and migration contract](docs/WEB-RELAY-RELEASE-CONTRACT.md).

## Performance and verification

### Earlier HTTP control-plane benchmark

| Metric | Python 3.1.5 | Go |
|:--|--:|--:|
| Mixed workload, requests/s | 233 | **988** |
| Dashboard, requests/s | 116.3 | **651.3** |
| Mixed workload p95, ms | 86.89 | **22.53** |
| Startup RSS, MiB | 43.1 | **22.8** |

On the same isolated Linux test host: **28,420 HTTP requests with no errors**, and 4.24× higher mixed-workload throughput. These measurements describe the HTTP control plane, not VPN throughput. [Methodology, workload and limitations](docs/http-performance-current-RU.md).

**Final panel load retest:** 16,000 HTTP requests, zero errors; up to 32 simultaneous requests, 48 synthetic profiles and eight subscriptions. Peak RSS 83,384 KiB (~81.4 MiB), six open file descriptors both before and after the run, highest measured per-batch throughput about 1,775 requests/s. Exact font bytes and ETags for both Dashboard fonts were verified through HTTP. This short isolated run is not an SLA. [Final performance report](docs/PERFORMANCE-FINAL-RU.md).

### New WEB relay and migration checks

| Test | Verified result |
|:--|:--|
| Previous 4.0.0 engine race test run | **1,163 PASS · 0 FAIL · 9 specialized SKIP**, 33 packages PASS |
| WEB tests with race detector | **122 PASS** in the exact final WEB run |
| WEB TCP transit | **4/4** carriers through separate local profiles |
| Caddy and local TLS/SNI | **4/4** through Caddy, another **4/4** through TLS |
| Chromium and actual Go relay | **8/8**: four carriers × two browser boundaries |
| UI: Chromium and WebKit | **18/18**: 9 screens in each engine, exact fonts |
| WEB load test | **80 sessions**, up to 16 concurrent; about 20 MiB in each direction; zero errors and zero remaining sessions/streams |
| Debian 12 service | **12/12** local checks in an isolated VM, including a real systemd service |
| WEB service replacement/rollback | **2/2**, two first-party licensed binaries, five protected files unchanged |
| Old update worker → separate systemd job | **3/3**, real services with an inert fixture action (not production migration) |
| Python → Go and forced rollback | **2/2**, private fixture root; administrator session, two clients and 17 selected files preserved |
| Fresh installation and forced rollback | **2/2** in Debian systemd, signed lab bundle; actual panel and WEB service processes |

Additional real local ACME HTTP-01 (Caddy + Pebble), four synthetic-provider OpenFlux transport modes, 21 verified Debian packages with 18/18 system prerequisites, and the signed catalog/transaction engine flow passed locally. [Current qualification summary](docs/FINAL-LOCAL-QUALIFICATION-RU.md). Evidence from isolated tests on 26 December 2026, not a guarantee of behavior on every VPS. The WEB load test used a synthetic TCP backend. Real Telegram clients, public TLS/ACME, complete operational installation and real external VPS qualification remain outstanding. A separate instrumented legacy-to-native owner migration was exercised on an isolated Debian VM. [Full WEB evidence](docs/WEB-RELAY-QA-RU.md) · [3.1.5 migration evidence](docs/LEGACY-UPGRADE-COMPAT-RU.md).

### Owner migration verification (4.0.1)

A real isolated Debian systemd migration 3.1.5 → 4.0.1 committed; the native panel and HTTPS login became available, 4/4 original core processes and 12/12 checked files stayed intact. The final exact build also completed a clean 3.1.5 → 4.0.1 migration and an authenticated panel-triggered signed update to 4.0.2 (queued → running → done), reusing 34 files with zero download bytes in that fixture. An intentionally induced readiness failure rolled back to Python with 4/4 core processes and 7/7 hashes preserved. Two local Go suite runs of the operator branch each recorded 1,097 PASS, zero FAIL and 24 SKIP, plus focused regressions; the final corrected tagged suite recorded 1,101 PASS, zero FAIL and 24 SKIP. These are isolated fixtures with synthetic data, not public VPS qualification.

## Legacy update button bridge (4.0.2)

The exact 3.1.5 installation can use its existing authenticated Updates screen after a one-time owner-controlled SSH bridge setup. The bridge exposes only the locally signed and host-accepted target, starts a dedicated systemd migration service, and verifies the native transaction result. The untouched old updater remains incompatible; do not create a v-prefixed numeric release alias. See [the bridge guide (Russian)](docs/OPERATOR-BRIDGE-4.0.2-RU.md).

A real isolated Debian 12 systemd trial completed bridge setup and the original authenticated 3.1.5 HTTPS UI returned queued → running → done with current version 4.0.2. The migration was not directly launched over SSH; all four old core processes survived, 10/10 checked files were unchanged and 8/8 listeners remained available. The HTTP endpoints used by the existing UI buttons were exercised. Unauthenticated and invalid-CSRF requests were rejected. Final Go suite: 1,112 PASS / 0 FAIL / 24 SKIP; bridge/bootstrap: 39/39. External production qualification remains separate.


## Owner-authorized migration and subsequent updates (4.0.1)

A separately tagged operator build supports exact host-local signed migration and subsequent signed panel releases. See the [operator guide (Russian)](docs/OPERATOR-TRIAL-4.0.1-RU.md). The regular build retains the independent production gate. This is not a one-click legacy GitHub update or fresh installation. Back up the entire VPS before an explicitly authorized local migration; a subsequent release requires separate acceptance bound to its exact signed identity and the installed source.

## Installation and updates

### Requirements

Target platform: Linux x86_64 (Ubuntu 22.04/24.04 or Debian 12), systemd, administrative access, a domain and available ports for the selected protocols. Local source builds and preflight need Go 1.24+, Bash and the project's vendored dependencies. The qualified laboratory WEB artifact was built with Go 1.26.12. Operational deployment requires exact signed packages, independently trusted keys and release qualification, as well as approved external components.

### Quick preflight

One-command inspection directly from GitHub (first authenticate the bootstrap script independently):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/xCodeOn/Onyx-Panel/main/install.sh) --preflight
```

**Inspection, not installation.** The root bootstrap verifies the SHA-256 of its pinned public source snapshot and builds the inspection tool from vendored dependencies. While the bootstrap still points at the previously published snapshot, this remote command does not test the new WEB-relay source in this tree. It does not start or stop services.

To preflight the current source checkout locally, from the project root:

```bash
bash scripts/install-update-build.sh
bash scripts/install.sh --preflight
```

The build produces four native Linux AMD64 executables and checksums in `bin/`: the panel, updater, helper and WEB relay.

> [!CAUTION]
> The installation, migration and operational update entry points reject unqualified deployment. Do not bypass these checks, install laboratory keys or overwrite running service binaries manually. A complete installation command will accompany the exact qualified package in [Releases](https://github.com/xCodeOn/Onyx-Panel/releases).

### Migrating from 3.1.5 without losing data

1. Create an independently verified backup of configuration, client records and keys.
2. Obtain the signed package, verify its checksums and independently establish trust in the release public key.
3. Inspect the appropriate `--plan-fresh`, `--plan-migration` or `--plan-update` mode with `--package` and `--public-key`:

```bash
bash scripts/install.sh --plan-migration \
  --package /absolute/path/to/signed-package \
  --public-key /absolute/path/to/trusted/release.pub
```

4. Perform operational migration only after publication of the exact approved package and complete installation instructions.

Planning does not mutate services, start external cores or replace restoration verification. [Installer guide](docs/update-INSTALL-RU.md) · [Update architecture](docs/update-ARCHITECTURE-RU.md) · [Private setup preparation](docs/BOOTSTRAP-PREPARE-RU.md) · [Signed native catalog](docs/NATIVE-REMOTE-UPDATE-RU.md).

## Development and documentation

```bash
go vet -mod=vendor ./...
go test -mod=vendor ./...
go test -mod=vendor -race ./...
bash scripts/install-update-build.sh
```

Use isolated test data and configurations. Browser tests require verified font assets (see [font provenance](docs/FONT-PROVENANCE.md)). Never include real client secrets or credentials in issue reports.

- [Protocol modules](docs/protocols-parity.md), [authentication](docs/auth-migration.md), [backups](docs/durable-restore-RU.md), [federation](docs/federation-migration.md).
- [Third-party component and license review](docs/THIRD-PARTY-RELEASE-REVIEW.md).
- [Release history](https://github.com/xCodeOn/Onyx-Panel/releases) · [Issues and suggestions](https://github.com/xCodeOn/Onyx-Panel/issues/new/choose).

## Support the project

Onyx is free and developed in spare time. If it is useful to you, a GitHub star and a donation help the project continue.

<p align="center">
  <a href="https://pay.cloudtips.ru/p/22326183"><img alt="Support the project" src="https://img.shields.io/badge/%E2%9D%A4%EF%B8%8F_Support_the_project-CloudTips-8b5cf6?style=for-the-badge"></a>
</p>

## License

First-party Onyx Panel source code, including the independent WEB relay, is [MIT](LICENSE). External engines, libraries, fonts and other assets have their own terms; the project MIT license does not replace them. See the [distribution review](docs/THIRD-PARTY-RELEASE-REVIEW.md) and [font notices/provenance](docs/FONT-PROVENANCE.md).
