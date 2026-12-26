# Linux deployment runtime adapter

Implements the `host.DeploymentRunner` interface using typed
`host.RuntimeStep` actions. Tests use recording/mock executors and temporary
files, not live VPS services.

- Fixed executable paths and strict argv allowlist, no shell or process-proxy
  environment inheritance. `LinuxExecutor` refuses real execution unless
  explicitly supplied with `Root: "/", AllowHost: true`. This cannot be used
  with the current fixture-only host engine.
- Xray validation runs `xray run -test -config <private JSON copy>` before
  publication. Staged config path/mode/symlink checks and a .json suffix
  are intentional; Xray uses the final extension to select parser.
- Managed systemd services use only the exact Onyx direct/AWG unit name
  patterns and the two fixed core unit names. Xray empty-inbounds config
  disables the unit; nonempty enables/restarts and verifies active status.
- Health checks have bounded deadline and interval; TCP lookup verifies exact
  local port from ss output, AWG reads only its public key, and MTU verifies
  corresponding interface. These verify local presence, not a successful
  external session or ownership of the socket.
- Runtime snapshots contain allowed stable unit state and opaque, bounded
  adapter snapshots; step hash prevents applying a mismatched rollback.
  Restores verify resulting service state; transient/failed/masked or unknown
  enable state is rejected rather than approximated. Runtime rollback occurs
  after the host engine restores original artifacts.
- Firewall, relay and adblock require explicit verified adapters. Firewall
  adapter must snapshot and restore only owned rules, never flush unmanaged
  rules or execute the rendered shell artifact. Relay/adblock adapters must
  verify actual application and restore owned runtime state. Without them the
  transaction fails before file publication.

No real Linux runtime commands were run for this migration. Production
qualifications still required: package binary paths/versions, staged Xray
assets/TLS and file ownership, authoritative relay validation, ownership-aware
firewall and adblock implementation, idempotent real service rollback,
AWG/MTU and port behavior on actual host, boot and interrupted deployment
recovery. The current host engine rejects the production root explicitly.

## Owned relay and firewall adapters

`RelayAdapter{Root, Commands}` accepts only private staged catalog JSON and
the exact legacy relay path. It checks every panel-owned name, secret format,
loopback backend, and carrier mode; the default and other unmanaged profiles
and unknown top-level fields must remain equal. It records the candidate and
prior digest; publication is verified before the typed restart. The runner
requires a relay restart in the deployment and checks both local relay
listeners 127.0.0.1:8080/8081 after the active-service check. During rollback,
the restored catalog digest and listeners are verified again. This is not a
real relay protocol handshake.

`OwnedFirewallAdapter{Root, Commands}` interprets the allow-listed generated
legacy firewall file as desired *rules*, never as a shell program. Both
existing Onyx nft tables, expected chain hooks, and ban sets/rules are required
before effect; unknown or absent schema fails closed. It inspects actual
handles, reconciles matching previous/generated rule identities, leaves
unknown rules alone, and retains handles, counters, comments, and ban sets of
unchanged rules. New untagged rules receive deterministic ownership comments.
Rollback deletes only newly added tagged identities that were absent before
and restores removed prior rules with saved counters. No flush, table delete,
set delete or unmanaged-rule deletion is in the executor allowlist. UFW
reconciliation removes only uniquely verified Onyx-commented entries from
previous ownership, does not adopt existing administrator entries, and records
ownership only after successful reinspection. It never enables/disables UFW.

This incremental executor requires an already provisioned baseline. First
installation/table creation, exact nft rule ordering in the presence of
administrator-managed rules, live UFW output syntax, concurrent independent
administrator changes, rollback after host failure, and real connectivity
tests remain qualification gaps. The ownership-aware UFW and nft changes are
separate commands: journal rollback compensates partial failure, not a single
simultaneous system transaction. Unknown or ambiguous ownership is rejected
instead of attempting to rewrite it. Counters of unchanged rules do not reset;
rollback restores captured counter values for reinserted rules, but activity
between capture and deletion cannot be recovered exactly by rule state alone.

## TUIC and traffic capture

TUIC is separate from Xray. The approved installed core path is
`/opt/onyx-next/cores/sing-box`. Configure `Runner.TUICCoreSHA256` and the
matching `LinuxExecutor.TUICCoreSHA256` from an independently verified core
receipt; no binary is embedded. The runner verifies SHA-256, filesystem
ownership on a real host, feature output `with_quic,with_v2ray_api`, and
`sing-box check -c` of the private staged JSON. It uses only
`onyx-panel-tuic.service` when applying TUIC. Empty inbound lists disable the
unit and nonempty lists enable/restart and check active status. TUIC is covered
by unit runtime snapshots and verifies the core again during rollback restart.

`BeforeCounterReset` is an explicit capture callback, invoked with a cloned
typed plan before runtime snapshot for Xray/TUIC/relay/firewall/start/stop
changes. Real `LinuxExecutor` requires it; isolated fixtures may opt in using
`RequireCounterSnapshot`. Read-only allowlist additionally admits exact
nft counters, fixed loopback Xray stats query, AWG dump, and systemd service
generation query (including primary mtproxy only for status). AWG dump
contains private key fields; a collector must discard them immediately and
never report raw stdout.

All added adapter and TUIC tests use mock commands and temporary roots, not
live nft/UFW/systemd/relay/TUIC services. Native parser qualifications supplied
by the protocol package are separate from privileged integration and must not
be represented as live-host success.

## Supervised restart and OpenFlux service runtime

`ServiceJobs` supplies narrow systemd observation and restart operations for
exact managed units. A verified restart requires both active state and a new
systemd InvocationID, rather than successful command exit alone. Core/direct
counter-resetting restarts require a capture callback for real executors.
Caddy validation only accepts private staged candidate paths; OpenFlux unit
validation uses systemd-analyze with exact permitted unit names.

The application `SystemRuntimeMux` delegates DNS to DNSSystemRuntime and
handles panel-path/restart jobs via an independently supervised worker.
`ExternalWorker` is required before snapshot, runtime apply or recovery of
a restart job. Panel/Caddy route verification uses an explicit probe;
`LoopbackPanelProbe` checks the exact prefix /__health on pinned loopback
backend and Caddy HTTPS with the configured DNS name and normal TLS
certificate checks. It is an opt-in real probe, never used in fixtures.
Module restart skips intentionally inactive units.

`OpenFluxServiceRuntime` is an isolated app adapter: verifies an approved
core binary digest, rejects unknown unit overrides, validates fixed legacy
systemd unit templates, snapshots exact unit artifacts and service states,
activates/stops and verifies stable service, and compensates on failure.
Document URL remains in the private file and is passed as one quoted
argument in the fixed legacy unit template. The optional ActiveOpenFlux
method derives activity from systemd, not stored enabled flags.

Real root-owned service accounts, production unit/artifact ownership,
supervised restart worker installation, Caddy route/TLS and live OpenFlux
transport qualification remain external release gates. The fixture
controller cannot run a real LinuxExecutor on a temporary root.

### Durable system jobs and OpenFlux service files

The signed helper now accepts exactly `system-job` with no arguments, checks its own installed release digest and the shared RuntimePermit before host access, reads only the fixed root-owned job/receipt and unit metadata, and executes the typed SystemRuntimeMux using the fixed LinuxExecutor and TrafficCollector. Bootstrap renders a separate disabled-until-qualified timer + oneshot. `VerifySystemJobSupervisor` checks the on-disk exact service/timer content, static service, enabled/active timer, no drop-ins, no pending daemon reload and loaded exact ExecStart. Production must not set SystemJobWorkerReady without this verification. The HTTP handler performs no service work: it flushes the response via ResponseController then records the matching durable job ID and millisecond timestamp. The external worker waits at least 2000 ms; unflushed pending jobs expire after five minutes. Timer tests/identity substitution/delay are fixture-only. Signed TUIC core digest is read from the fixed trusted path; active TUIC without it fails before module restart.

**Deliberately unavailable in live mode:** panel restart and panel path changes. The current controller holds Data/Users/system locks through restart + route health; a new panel composing its controllers can block on those same locks. A correct future supervisor requires an independent durable maintenance marker, blocked mutation/workers, a non-self-deadlocking lock release/reacquire state machine and end-to-end readiness after commit/rollback. A health-only endpoint is not final readiness. The module-only helper does not claim that panel/path qualification.

OpenFlux `FixtureOpenFlux.ServiceGroup` is an explicit trusted installer callback for the fixed service account. In live composition it is mandatory, resolves the numeric group (never user input), and provisions root-owned 0750 profile directories without group write, requiring trusted existing parent ownership and traversal. New URL/key files become root:service-group 0640, existing accessible safe modes are retained; wrong existing ownership/ACL prevents application. Interrupted initial creation may leave an empty owned directory for safe reuse; no recursive removal, arbitrary path/chown or live service execution is added to tests. Fixture race verifies the exact profile group/mode, absence of group write, and rejection of changed directory metadata.

### Panel restart/path supervisor follow-up

Qualified composition additionally requires `PanelMaintenanceReady` (separate from module timer readiness). The signed timer helper now dispatches a panel/path job to `SystemMaintenanceWorker`; the previous startup-lock deadlock is eliminated in source by a separate root-owned `system-restart-transaction.json` plus short Data/Users lock sections. The shared installer lock spans the transaction, so release/restore/component workers cannot overlap. A maintenance marker guards request and worker admission; the old process must report drained with exact job identity before capture, then it is stopped with no shared state locks held. Path artifacts are recomputed by the approved renderer, both Caddy revisions are validated, and old/new exact metadata/bytes are conflict checked before publication or rollback. The candidate must report the signed job/version/hash through pinned loopback HTTP and normal TLS on the new path, and the active service MainPID executable must match the signed binary. Only then does finalizing permit full runtime composition; final health is a distinct check. Failure or interrupted prepared/candidate phase restores exact original files with old path and rechecks old candidate and old full runtime. Finalizing recovery may complete only with exact full readiness; otherwise roll back. Guard stays in place on uncertain rollback; terminal job scrub and marker cleanup are durable. No real service invocation or production claim is made by fixture tests. Live enablement additionally depends on qualified main-process startup and health wiring and independent host validation; source preview remains locked.

### External backup restore supervisor

The fixed signed helper `restore-job` has its own systemd oneshot and active timer verification; both are disabled until independent release qualification. It shares the installer/update lock, validates the immutable installed panel identity, durably acknowledged job and hash, then drains the old process and workers, captures traffic and exact prior runtime inventory. TLS/MTProxy refresh writer timers are quiesced (their original service states must be idle); system/restore dispatcher timers remain active and serialized by the installer lock. The old panel stops without holding its startup Data/Users locks. Recovery uses the authenticated prior Xray artifact from the owned job snapshot for bridge metadata classification and independently validates the actual listener identity.

Before any backup target is written, the complete typed native renderer receives an in-memory archive overlay and actual prior runtime inventory. Candidate registry/profile structures, local identity, site/defense/DNS settings and archive Xray semantic equivalence/AWG metadata exact bytes are checked. Candidate remote policy pins and the expected input hashes are durably retained. **Raw archived Xray and AWG metadata are deferred** in external restore: the backup journal captures their original metadata and expected candidate bytes but only the typed host deployment validates and publishes them. Therefore an interruption before typed reconciliation leaves the prior executable daemon configuration intact. Prior derived artifacts and inventory are rechecked before candidate activation. After a successful candidate, the outer backup journal still verifies the exact archive-owned bytes and metadata.

On failure or interruption after potential activation, reverse typed deployment is mandatory even if disk bytes have already rolled back; the old running Xray policy cannot be inferred from disk. The reverse transaction uses the authenticated captured prior pinned policy and verifies its original policy identity, never asks fresh DNS for rollback endpoints, and verifies exact old artifacts, modes, UID/GID and managed inventory. Old/new candidate probes and full readiness are distinct, require fixed loopback HTTP plus pinned loopback TLS, job ID/version/binary digest headers and actual active MainPID executable SHA. Previous administrator/observer session key is rotated on restoration/rollback. Finalizing authorizes only runtime composition, never user requests or background mutation; the external supervisor resumes original timer states and clears the marker only after verified full health.

**Native extension and limits:** native archives now also contain optional `panel/site-source.html` plus preview flag `published_site`. Legacy archive formats lacked published source (only draft/settings); missing source cannot be reconstructed, so changed site settings without a source reject explicitly. Valid source is published through the existing verified landing editor with unchanged draft and exact canonical prior assets on rollback. Native reader accepts legacy archives; old Python importer may not understand the new optional source entry. Failover desired settings are admitted only with valid restored cascade revision and qualified worker. DNS/adblock marker/fragment changes are separate durable derived operations using existing qualified active Unbound and unchanged trusted local cache digest; candidate count and domains must match that cache, then actual parser/reload/blocked-response proof, with exact old metadata rollback. No remote blocklist download or implicit resolver installation during restore. Defense desired-port/toggle changes require no changed imported pending/hit/ban ownership, no discarded old pending observations, bound worker and approved collision-free/unoccupied port, with an explicit **pending** listener receipt until the guarded worker verifies activation after maintenance. Equivalent settings are preserved, foreign active claims/ban intents reject. Installation-sensitive MTProto host/secrets, manifest and Xray path must remain local-compatible rather than importing another installation's identity. Original manually drifted core/derived artifacts, missing trusted policy/cache, unsupported metadata or oversized private snapshots reject before unverified activation; complete live qualification is not claimed.

Fixtures cover all seven native protocol restore/reverse branches (exact noncanonical archive registry/Xray bytes, original UID/GID/mode and managed inventory), actual typed host simulation with Xray-only candidate full-health failure forcing old running revision reapply, private subprocess crash before derived publication, no DNS re-pin for authenticated candidate/rollback, external job session rotation and timer lifecycle, source site/draft and failover restore, derived DNS enable/blocked-proof failure rollback, and pending-only defense authority. These are isolated software tests; no actual daemon, device, customer machine or live installation was modified.
