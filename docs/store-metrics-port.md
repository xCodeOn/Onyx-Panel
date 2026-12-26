# Onyx 3.1.5 → Go: persistence, monitoring, quotas, audit

Scope: independent native Go packages `internal/store` and `internal/metrics`, against public baseline commit `47c476d093623ec70ab6494b3dd66ceacb708399`. No Python runtime is used by these packages. All test inputs are temporary fixtures, not live VPS state.

## Implemented

| Baseline feature | Native Go entry point |
| --- | --- |
| `data.json`, `users.json`, `traffic.json`, private state paths | `store.LegacyPaths`, `store.Under`, `ReadObject`, `ReadJSON`, `ReadOrEmpty` |
| Compact atomic JSON saves | `store.AtomicJSON`; same-directory unique 0600 file, fsync, atomic rename, fsync parent |
| Read-modify-write state | `store.UpdateObject` and `WithLock`; per-document flock across cooperating processes |
| Parsed JSON cache | `store.Cache.ReadObject`; inode/mtime/ctime/size invalidation, isolated copies |
| Linux CPU/RAM/swap/disk/load/uptime | `metrics.Sampler.MakeSample`, `Sample`, `CollectOnce` |
| Aggregate Xray, panel, Caddy, relay, OpenFlux profiles and AWG profiles | fixed read-only systemd queries, batched over 128 units per process |
| 24h raw history, 30d hourly rollups, dashboard error file | `RollHourly`, `RangeSeries`, `DashboardData` |
| Login/admin audit journal | `RecordAudit`, `AuditEntries`; max 500, oldest evicted, Unicode length bounds |
| Monthly traffic quotas | `ValidateLimit`, `MonthKey`, `RollBases`, `UsageFor`, `Evaluate`, `Limits`, `ExpiredMarks` |
| 80% warning, 100% stop, re-enable after new month / reduced consumption | `PlanLimits` typed actions/notice planner |
| CPU/RAM/disk/load alert and recovery threshold/cooldown | `PlanAlerts` pure transition/notification planner |
| Client totals, traffic history, sparklines | `TrafficInfo`, `ClientTotals`, `AppendTrafficHistory`, `Sparkline` |

Files remain JSON with their old names. Unknown fields and exact 64-bit counters survive read-modify-write (decoder uses `json.Number`). A missing document can be explicitly initialized; malformed documents, symlinks and non-regular files are rejected instead of silently overwritten. No root-owned parent path is accepted from an HTTP parameter. New lock files require cooperating writers; old Python/Bash writers that do not honor these locks must not concurrently mutate the same state during production cutover. Metrics collector uses the legacy `metrics.lock` path to cooperate with the old collector.

Changes intentionally fixing unsafe/inaccurate baseline behavior:
- Original hourly aggregation froze the first three measurements of the hour; Go finalizes completed hours and renders the current hour from the live tail.
- Counter reset, reboot or stale traffic must not invent rates; rates appear only following genuine valid observations. Monthly arithmetic floors negative per-direction usage at zero, matching original code.
- Unknown fields survive metrics updates. Malformed old state fails closed; it is not replaced with default administrator data.
- Service collection uses bounded, read-only batched queries instead of starting one subprocess per profile.

## Verification

Go unit tests: 5 store tests and 5 metrics tests, all PASS; same suites PASS under `go test -race`. Storage test exercises 640 cooperating transactions (32 goroutines × 20 updates), atomic file permissions, no temp-file leftovers, cache invalidation and no mutation of malformed source; metrics fixture exercises rates, first/next CPU measurement behavior, reboot, RAM/disk, profile aggregation, history and quota thresholds, alert cooldown, new-month transition and audit rollover.

Synthetic 2,000-profile Go microbenchmark (Linux amd64, EPYC, 100 iterations per case):
- cold parse per read: 1.781 ms/op, 1,823,591 B/op, 28,052 allocs/op;
- cached parsed snapshot with independent returned copy: 0.553 ms/op, 836,388 B/op, 4,012 allocs/op.

Approximately 3.22× speedup over the Go cold path for this fixture. This is **not** a complete-panel comparison against Python or a VPS latency benchmark.

## Integrating and remaining qualifications

`paths := store.LegacyPaths()`; `sampler := metrics.NewSampler(paths)`.
`sampler.CollectOnce(ctx)` is the actual collector; `sampler.DashboardData(hours,time.Now())` returns the old dashboard collector document shape.

`PlanLimits` and `PlanAlerts` do not execute privileged commands or send Telegram/push notifications. A worker/service layer must run operations after a synchronized transaction and reconcile failures; the generated notices are ready for bell/Telegram adapters. Certificate expiry, actual service enable/disable, remote-node collection, worker scheduler wiring and the panel's HTTP rendering/integration are outside this module's test coverage. No claim is made that the complete old UI or all VPS operations are already migrated.

The test suite deliberately uses mock /proc and systemd service replies; the production sampler's exact behavior on real Debian/Ubuntu VPS installations still needs qualification.
