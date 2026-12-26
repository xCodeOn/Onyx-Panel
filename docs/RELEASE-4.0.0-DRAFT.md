# Onyx Panel 4.0.0 | Go Edition

**Черновик / draft — не публикация.** Release notes describe the intended 4.0.0 change set; the production gate is still closed. Do not create the stable tag or claim readiness from this template.

## Главное / Highlights

- Новый нативный Go control plane; исходные CSS, JS, интерфейс, локализация и совместимые форматы данных сохранены. / Native Go control plane with the original UI, localization and compatible data formats.
- Подписанные неизменяемые релизы, Ed25519, SHA-256, переиспользование неизменённых файлов и журнал отката. / Signed immutable releases with artifact verification, unchanged-file reuse and journaled rollback.
- Нативные модули клиентов, подписок, нод, каскадов, firewall, DNS, мониторинга, резервных копий и уведомлений. Реальные сетевые эффекты остаются за явными адаптерами. / Native modules with explicit adapters for actual network effects.
- Подготовлены адаптивные скриншоты, русская и английская документация. / Responsive screenshots and bilingual documentation.

## Подтверждённые промежуточные измерения / Development evidence

- HTTP A/B Python→Go: 3,640 measured requests, zero errors; dashboard throughput 8.92× at concurrency 12, startup RSS 43.15→16.75 MiB, scenario peak RSS 72.83→75.38 MiB.
- Separate Go cache before/after: 3,600 requests, zero errors, `/clients-state` single-connection gzip p50 0.595→0.160 ms with identical JSON.
- 147/147 baseline inventory requests completed; 50 deliberately returned HTTP 503 where runtime adapters were absent. This is not a production functionality percentage.
- 28 visual pairs: 20 identical, max changed area 0.28649%; matching sandboxed service-worker warnings in settings, no failed HTTP.

These runs were intermediate isolated builds with synthetic data (no live VPS, TLS reverse proxy, real tunnels, external providers or update downtime measurement). See [HTTP report](http-performance-RU.md), [route audit](feature-coverage-audit-RU.md), [cache report](client-state-cache-RU.md), [visual report](ui-parity-RU.md).

## Before publication — required evidence

- [ ] Exact versioned source and binaries, deterministic package manifest, license and all required component artifacts verified.
- [ ] Entire integrated test/race/vet/build suite with current counts, no unresolved high-severity findings.
- [ ] Fresh install, in-place 3.1.5→4.0.0 migration, interrupted migration, next-version update and rollback on isolated supported Linux systems, actual services/health/permissions and existing state retained.
- [ ] Real protocol/client/federation operation, firewall/owned bans, DNS, TLS, backups and recovery, cloud/Telegram/Web Push, external component/update workers and browser actions verified where advertised.
- [ ] Exact artifact qualified by independently trusted signed receipt, production runtime authorized by release policy; no test/fixture permit accepted.
- [ ] Final install/update instructions exercised against exact release; screenshots from exact version with sanitized state.
- [ ] Review complete source and archive for secrets, private signing keys, actual customer backups, unsafe generated files, licensing notices and unnecessary build intermediates.
- [ ] Preserve the original CloudTips donation blocks verbatim in both README files.
- [ ] Final SHA-256 checksums generated from the actual release assets; verify them after copying the release bundle. No placeholder hashes.

## Files / Assets (to be populated only from the actual release)

Publish exact filenames, byte sizes, supported architecture, signed manifest and signature, source archive, and `SHA256SUMS`; provide the independently trusted public key fingerprint through the authorized distribution channel. Do not put private keys or customer state in the release.

Once the approved asset set exists, generate checksums over **only** the explicitly approved files and verify locally with:

```bash
sha256sum -c SHA256SUMS
```

A checksum is an integrity check, not a substitute for an independently trusted signing key or exact qualification. Do not publish a stable release until the gate and all required evidence are complete.
