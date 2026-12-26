# Qualified signed update / component factory

Source-level composition (production gate remains closed):

```go
qualified, err := app.PrepareQualifiedUpdateControllers(ctx,
    app.QualifiedUpdateControllerInput{
        Permit: permit, Domain: domain, Prefix: prefix,
        Services: qualifiedCore.Services,
    })
```

- `qualified.Identity` is read-only verified installed release ID, version, sequence and exact panel SHA-256. It checks signed active tree integrity, immutable current-link identity before/after verification, trusted regular-file ownership/modes/no hardlinks and the opaque runtime permit. No host reads occur before the production gate.
- `qualified.Updates` uses a read-only `update.Engine` without any mutation-capable controller. It only plans, verifies and queues through `ExternalUpdateScheduler` at fixed job/receipt/status paths.
- `QualifiedLocalUpdateSource` reads only installer-owned private directories directly beneath `/var/lib/onyx-panel-update/packages/`. Each has `manifest.json`, `manifest.sig`, `qualification.json`, `qualification.sig` and `files/`; no browser-selected URLs or directories. A candidate must have valid release signature, higher sequence, exact native panel/updater/helper artifacts and approved service labels; independent qualification must bind source active version → target version → exact panel binary SHA-256. Unknown source, digest, scope, conflicting sequences or untrusted paths fail closed.
- `qualified.Components` is the signed local component catalog and external scheduler; it has no worker runtime attached. `qualified.ComponentWorker` is separate and has concrete typed service controller, exact authenticated loopback drain ID/version/digest check, scoped systemd enumeration for OpenFlux/AWG (failed/unknown/unowned units are refused), traffic-counter snapshot, and local signed-candidate validation.
- Candidate validation restages the digest-verified Linux AMD64 ELF as private executable and invokes exact non-shell checks (Xray current config parser with fixed asset location; OpenFlux help; AWG version; MTProto help). Outputs are not returned/logged, timeouts bounded. Actual service restart/health and rollback remain separate. The external worker still requires qualification of these operations on the target host; no live process or network run occurred in development.
- The migration marker path used by component maintenance conflict detection is now `/var/lib/onyx-panel-migration/release-migration.json`.
- Tests use actual signed temporary trees and independent synthetic keys, tampered current artifact and mismatched source qualification, exact typed fixture unit enumeration, and production gate refusal. No fixture signature can authorize a production host.

The factory propagates the independently verified Xray core SHA-256 from the qualified service executor; the separately started component worker reads only the fixed private root-owned Xray digest pin. Xray component transitions now capture counters using the old verified binary, durably journal the exact old pin bytes/mode/ownership alongside the old binary, publish the candidate and new signed SHA pin under maintenance, and rebind the external runtime executor and counter collector before verified restart. Rollback restores both exact old artifacts and the old runtime. A persistent signed committed Xray install proof is published only after verified activation; the running panel can use ReadQualifiedXrayDigest to revalidate a changed pin against that proof before selecting the executable, while maintenance/journal presence blocks it. A static executor refuses a changed digest until refreshed; no live transition has been host-qualified.

The externally supervised worker can dispatch `app.RunQualifiedComponentJob(ctx)`: it validates the signed updater binary and running process digest, exact component service cgroup and bootstrap unit, trusted panel domain/path environment, fixed digest pin and qualified controller before proceeding. Preview gate is always enforced before IO.
