# Background worker migration

The native scheduler inventories all 13 startup workers declared in legacy
`panel.py` and adds the separate native server-metrics sampler. A nil
dependency is represented as **unavailable**, not as a successful no-op.

| Legacy task | Go implementation | Runtime boundary |
|---|---|---|
| heal_caddy_route | Scheduled one-shot adapter | Caddy configuration validation, atomic rollback, service reload |
| expiry_sweep | Native expiry decision and notification | Client enable/disable, remote subscription purge |
| notifications_worker | Native expiration reminder and delivered-day marks | Telegram HTTP adapter |
| backup_worker | Native backup.Tick with local retention | Cloud/Telegram upload clients |
| failover_worker | Scheduled adapter | Real cascade probe and transactional route switch |
| openflux_watchdog | Native pure check interpretation, operation plan, reconciliation | Fetch, profiles and privileged OpenFlux start/stop adapter |
| limits_worker | Native monthly counter baseline, quota plan, checked effects and per-client mark merge | Client controller and notification |
| alerts_worker | Native configured thresholds, recovery/cooldown | Metrics source, notification; cert_watch adapter |
| traffic_sampler | Native cumulative history and sparkline data | Client registry/traffic source |
| censor_worker | Scheduled adapter | Authorized probes and persistent transitions |
| defense_worker | Scheduled adapter | Actual listener ownership, firewall calls |
| unbound_worker | Scheduled adapter | Service status/restart, explicit resolver rollback |
| adblock_worker | Scheduled adapter | Blocklist download, transactional configuration/reload |
| metrics_sampler (additional) | Native metrics.Sampler.CollectOnce | Explicit proc/disk/service probe dependencies |
| warp_check (optional) | Scheduled adapter | WARP controller's actual configured probe |

All tests run against temporary state and injected deterministic adapters. No
live service, provider, firewall or proxy is invoked. The runner schedules
one synchronous execution per task, backoffs after failures, recovers panics
without exposing panic content, and joins workers on cancellation. Runtime
adapters must honor context deadlines; the scheduler cannot forcibly stop a
non-cooperative implementation.

The quota worker checks adapter success before marking an access change,
preserves unrelated state, and treats conflicting state updates as failures.
It is not a crash-proof transaction across the persistent store and host
service. Integration must add a durable reconciliation mechanism for crashes
between service effect and state commit and serialize conflicting
administrator operations. The OpenFlux health and runtime state have the
same cross-resource limitation. A failed service operation never generates
a success notice. Notification delivery and configuration are independently
testable; a quiet or disabled notification is not marked delivered for the
expiry-reminder path.

The package does not start workers automatically. The application bootstrap
must explicitly inject real controllers and a root-owned state directory,
then start/stop the runner with process lifecycle. Runtime coverage is
limited to the native task bodies and fixture tests; unavailable tasks and
live VPS qualification remain release blockers.
