# Optional Onyx 3.1.5 → 4.0.0 migration bridge, candidate source

This is first-party compatibility code for the existing user's frozen Onyx
3.1.5 worker, not a second application runtime and not an installed service.
No old application source is included here. `prepare_worker.py` applies
precise changes to a supplied original worker whose SHA-256 must equal
`a6143305b885a9ad1492f547375f20a605d442b10581ba554274f680d51f71bb`
(frozen 3.1.5 baseline). The original worker is not copied into the package.

Important: the current Go production gate and handoff plan deliberately deny
production. The bridge checks both the exact independently pinned native
updater and its real read-only signed plan before admitting a request. No
receipt exists and no job is started if that check fails. Do not install
the example unit until separate production qualification.

## Operator path to prepare before the numeric v4 release

Old 3.1.5 uses Git tag ordering, not GitHub release metadata: a
`v4.0.0` tag becomes visible to unpatched clients even if a GitHub release is
draft/prerelease/nonlatest. The historical updater may fall back to its
cached Python package on failed fetch, then stamp the requested v4 version.
A compatibility shim inside that release would run after legacy service
stop and while its host lock is held, and the native controller also rejects
an active old web-update service. No stable numeric tag should expose that
unsafe path. **A normal semantic stable tag `4.0.0` without leading v, with
release title Onyx Panel 4.0.0, is the safe discovery-boundary convention.**
Both old Python and old shell ask Git for `v[0-9]*` refs and accept only
`^v[0-9]+\.[0-9]+\.[0-9]+$`. Therefore they automatically ignore the real
`4.0.0` tag, and all old RC refs. Do not additionally create a numeric
`v4.0.0` alias. Local Git fixture tests run both exact historical
selection paths; the negative control verifies that adding `v4.0.0`
immediately exposes an update to unpatched 3.1.5.

The public Git tag `4.0.0`, signed package manifest version `4.0.0`,
and bridge's internal display/selection `v4.0.0` refer to the same
qualified immutable release but are deliberately different labels.
Release asset/installation links must use the exact non-v Git tag;
the internal bridge must never translate it into an old updater request.
The same non-v convention is needed for subsequent stable releases
while unpatched old clients remain in service. Historical old `v3.x`
release/commit history can remain unchanged.

This solves automatic legacy discovery of incompatible releases, **not an
automatic transparent migration of still-unpatched clients**. All old
hosts require a separately authenticated one-time operator bootstrap or
maintenance bridge first. A manually forced arbitrary `ONYX_PANEL_REF`
can still hit the old cached-package fallback even if that ref does not
exist remotely, so explicitly forbid invoking the historical updater
for either spelling of 4.0.0. A normal release and its links may only be
published after the full production qualification succeeds; changing the
tag convention itself does not open the production gate.

Staging (not installation) example using the old worker already supplied by
the owner or the reviewed checkout. The command creates only a new file in
a private temporary directory and fails on a wrong original digest:
```sh
WORK="$(mktemp -d /tmp/onyx-legacy-stage.XXXXXX)"
python3 -I -S prepare_worker.py /path/to/original/onyx_update.py "$WORK/onyx_update.py"
```
Review the produced patch and exact output hash. Keep the original file and
mode in a durable independent backup. No source ZIP or installer should
silently overwrite the old worker. A future host-side atomic installer must
quiesce concurrent updates, prove root-owned paths, back up original
worker/updater/unit with exact digests/modes, deploy identical verified
adapter bytes beside the old worker and at the dedicated fixed launcher
path, install the exact standalone unit and migration-only rejection
shim `onyx-panel-update.example` (which must replace historical
/usr/local/sbin/onyx-panel-update so SSH cannot select latest and enter the
old fallback), reload systemd, and restore all
originals if staging, verification or restart fails. The private fixture
bootstrap exercises atomic wrapper swap/rollback; *actual worker/unit
deployment and recovery are still to qualify on a disposable Linux host*.
Do not start that process on a production host until the native gate and
all real release qualification requirements pass.

## Fixed non-browser-controlled trust and state

The candidate adapter uses fixed paths, not arguments from the web browser:

* Existing old lock: `/var/lib/onyx-panel-update/action.lock`; legacy state
  remains unchanged until actual migration.
* Private bridge workdir: `/var/lib/onyx-legacy-bridge`, root-owned mode 0700,
  outside the native mutable-state rollback tree. Its migration-bridge.json
  (0600) is independent of the old status and stays authoritative across
  rollback/worker replacement. The package is a fixed root-owned offline
  subdirectory here, not a downloaded web choice.
* Root-controlled `/etc/onyx-panel-legacy-bridge/config.json` binds five
  lowercase SHA-256 identities: release_id, binary_sha256, updater_sha256,
  release_key_sha256, qualification_key_sha256. Release and independently
  authenticated qualification public keys must differ; detached signatures,
  exact qualification and signed manifest are read by native updater.
* The pinned `/usr/local/lib/onyx-legacy-bridge/onyx-updater` is executed from
  its already-open verified inode with a minimal environment. Local package
  and independent trust paths are fixed. Native `install-plan` must affirm
  production_allowed, qualification_verified, exact migration mode, actual
  non-fixture host, no blockers and exact signed target artifact. A synthetic
  receipt and a development fixture cannot provide that authority.

The exact old-worker patch replaces historical Git discovery with
`catalog_locked`: present the internal canonical target only when the
independently operator-staged exact native package passes current signed
read-only migration preflight. Unknown/stale legacy cached tag results,
expired catalog results, changed manifest/binary identity, active old
worker, or missing qualification are refused before queueing.
The CLI never fetches a public package or interprets a remote tag here;
an authenticated operator must stage exact signed package + independent
trust/qualification first. The exact old-worker patch also intercepts
the authenticated selected target
before the historical updater starts. It allows only v4.0.0 and denies all
older/unknown targets while bridge mode is active, avoiding the historical
offline fallback. The old web-update service entry itself is refused, rather
than becoming a nested migration launcher. The patched old status endpoint
reads bridge receipt *before* legacy cached status and does not infer a
result from the old unit vanishing. Parallel admission remains exclusively
under the existing action lock.

Scheduling is nonblocking into the dedicated example unit ordered
After=onyx-panel-web-update.service. The dedicated job again confirms old
unit loaded/inactive with no PID or pending job, re-runs the signed native
admission and checks exact queued identity, no existing native migration
journal or terminal receipt, then claims the durable job.
No actual installer is invoked unless all gates pass. Current source
intentionally fails read-only plan qualification.

After native CLI runs, it can mark success only on its exact production
committed report, matching root-controlled native terminal archive, absent
active journal, exact current unit hash, selected release and binary hash,
running native process executable identity. Nonzero exit is not itself proof
of rollback; only matching native rolledback archive, old unit hash, active
old panel/version and removed candidate pointer are recognized. All other
failures, timeouts, lost jobs or ambiguous outcomes stay blocked as
recovery_required (a process killed while running retains running for
operator reconciliation). No automatic retry or arbitrary recovery CLI is
provided. Explicit native recovery and independent reconciliation remain
operator-qualified steps.

The qualified Go native update coordinator consumes the same canonical,
root-private receipt through a read-only adapter and independently signed
active release identity; a committed archive and absent pending marker are
required before 'done'. Pending, failed or mismatched state blocks new
native update admission. Verified completion is held in the UI for 120s so
an automatic refresh cannot hide completion from the old browser. Further
normal native releases do not inherit an unrelated historical done state.
Subsequent native updates must use the existing signed package/catalog
and verified artifact rules. A normal public GitHub release tag only
locates the package; it is not update authority and cannot replace
independent trust, manifest signature, exact artifact hashes, or
transaction/rollback qualification. Automatic remote catalog acquisition
is a separate native installer/updater integration, not implemented by
this bridge.

## Tests and limits

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_adapter test_release_tag
bash -n onyx-panel-update.example
```

The Python tests exercise actual candidate adapter functions and generate
the patch from the exact frozen baseline worker when the development
checkout contains it at sibling `baseline/onyx_update.py`. All native/systemd
responses are intercepted in-process; no authentic qualification is forged,
no host is altered. The 3.x source is not distributed in this module.
A stand-alone candidate ZIP can run pure adapter tests; the seven
worker-patch tests skip unless the exact original baseline is supplied
in the expected sibling development checkout. There is no implicit fetch.
The legacy tag tests use a disposable local Git repository with old
stable/RC refs, a normal non-v stable tag, and a deliberately unsafe
v-prefixed negative control. They run the exact frozen Python discovery
function and the precise pure old shell tag selection/version assignment
expressions; no legacy installer executes.

Native Go focused tests from the project root:
```sh
go test ./internal/app -run '^TestLegacyMigration' -count=1
```

No production gate changes. Real bootstrap lifecycle, actual systemd ordering
and systemctl properties on target host, exact trusted production release
identity and terminal data-plane/runtime checks, lost-job recovery, complete
legacy migration and full fresh/service/transport qualification remain
required. Do not mistake this candidate bridge for deployable stable code.
