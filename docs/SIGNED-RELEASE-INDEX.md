# Signed stable release index (preparation contract)

This is a nondeploying validation primitive in `internal/update/release_index.go`.
It is not a public catalog, downloader, automated updater, or qualification
receipt. The current native controller continues to read only locally
qualified packages. ProductionAllowed remains false.

The index JSON is canonical compact Go JSON (field order from ReleaseIndex,
no extra whitespace). A detached 64-byte Ed25519 signature covers the byte
prefix `onyx-panel:release-index:v1\0` followed by the exact JSON. The caller
must independently trust the signing key; metadata cannot select its own
key. No key is created or published by this implementation.

- Format 1, stable channel, linux/amd64, canonical numeric version only.
- Generation monotonically increases with each index renewal. Exact same
  generation/digest/identity may be retried; conflicts or rollbacks refused.
- Release identity binds version, positive manifest sequence, and SHA-256
  of exact existing signed manifest. Installed RC/preview identity can
  transition to a newer-sequence stable version; immutable stable tags cannot
  change bytes at a new sequence.
- Validity period at most seven days; expired data, invalid timestamps and
  issuance over five minutes ahead of trusted local time are refused.
- Four metadata references bind exact size/hash of manifest, its detached
  signature, independent qualification, and its detached signature. The
  qualification bytes only match the index; the existing independent
  qualification verification is still mandatory.
- Metadata URLs derive exclusively from the known GitHub repository and
  stable numeric tag without a leading v (for example 4.0.0). The exact legacy
  3.1.5 auto-updater only selects v-prefixed numeric tags; omitting the prefix
  prevents an unpatched legacy client from mistakenly selecting this native
  release. A separate authenticated migration remains mandatory. No URL or
  redirect is accepted from JSON.
- After verifying the existing manifest signature, exact manifest identity
  must match the index. Artifact URLs are flat content-addressed asset
  names (artifact-SHA256-SIZE) in the same tag. Identical hash/size pairs share
  an asset; manifest-defined installation paths and modes remain unchanged.

A production caller must maintain a separately trusted monotonic checkpoint
(installed release identity, highest accepted generation, checkpoint index
hash and release identity) in durable private storage, check and update it
atomically, fail closed for absent checkpoint on an existing installation,
and refuse tampering/replay after restart. Never load checkpoint or signing
key from release files. A transport must accept only the fixed verified URLs
and separately allow-list the actual official GitHub asset redirect policy,
enforce TLS, time/size bounds and exact blob integrity, validate nofollow
staging paths before exposing files, and re-check freshness/checkpoint before
acceptance. The pure parser has no file or network operations. A separate read-only
transport now retrieves the index JSON and detached signature from the fixed
nonnumeric tag `onyx-native-stable-index`, and the four hash-bound metadata
assets from the verified plain numeric release tag. The client uses fixed
anonymous GETs, no proxy/cookies/cache/compression, TLS >=1.2, bounded
connection/header/body time and length, and at most one redirect to the
exact official release-assets.githubusercontent.com hostname and bounded
production release-asset path/query. It rejects unexpected redirects and
redacts transport error details. Real local TLS fixture and adversarial
RoundTripper tests pass; no production HTTP request was made. Durable local checkpoint and artifact staging helpers are described below.
Actual official redirect qualification and updater-controller integration
remain separate. Independent distribution
rights and production qualification remain prerequisites.

## Local persistence and content-addressed staging

`AcceptReleaseIndex` is a Linux-only local checkpoint reader/writer. The
caller supplies a signature-verified installed identity and an explicitly
provisioned private directory (owner current updater account, mode 0700,
trusted nonwritable ancestry). Creation requires explicit fresh initialization
and a zero installed identity; an existing install with a missing checkpoint
fails closed without creating even a lock. Existing checkpoints cannot be
reinitialized. The caller must seed the checkpoint during authenticated
fresh provisioning; migration requires a separately authenticated seeding
procedure, which is not provided here.

The checkpoint uses an owner-only regular 0600 file and stable private
flock file. Descriptor-relative O_NOFOLLOW/O_NONBLOCK reads reject symlink,
hardlink, FIFO and unsafe owner/modes. A bounded canonical JSON parse,
monotonic generation/sequence/version checks, installed-identity rollback
checks, an exclusive cancellable lock, compare-and-re-read, fsync before
atomic rename, directory fsync, and final reverify serialize simultaneous
updates. This is a local trusted-filesystem model, not protection against
a privileged account rolling back the whole disk or deleting its own state.

`StageIndexedArtifacts` downloads an explicitly selected set of exact
manifest paths (normally the existing Engine's changed-file plan) to a
separate already-created 0700 private directory. It binds the exact signed
manifest and qualification metadata references again, derives fixed
content-addressed asset names/URLs, de-duplicates matching digests/sizes,
streams up to the exact signed length with SHA-256, reuses only exact cache
entries, and publishes 0600 private files with renameat2 NOREPLACE and
fsync. It refuses to overwrite a bad or concurrently created file.
No executable is run. Existing directory-based installation remains a
separate operation: the signed package must be constructed/verified,
independent qualification checked, all gates satisfied, and freshness and
checkpoint reverified before activation. These new helpers are not
automatically invoked by the production controller.

Local tests exercise a real HTTPS fixture for stage transfer and exact
cache reuse, no fetch of unselected artifacts, malformed/truncated/oversize
or hash-mismatched responses, symlink/FIFO/hardlink/permissions failures,
and concurrent filename refusal. Checkpoint tests cover generation races,
rollback/conflict, same-generation no-op, lock cancellation, malformed
data, and unsafe ancestry/files. No actual GitHub request or publication
was made.
