# AWG topology → adblock native deployment adapter

Legacy reference: `onyx-panelctl: adblock_reapply` and `onyx_adblock.py: gateway_ips/render_conf/apply`.

Composition: `platform.NewQualifiedAdblockDeployment(permit, tempDir)` constructs the fixed qualified Unbound runtime; supply the result as `platform.QualifiedCoreInput.Adblock`. Private fixtures may inject `AdblockDeploymentAdapter{Root, Resolver}` with a typed fake command/DNS runtime.

The deployment engine writes registry data last, so Runner.Validate explicitly passes the staged users registry and the adapter retains only validated AWG gateway IDs, not user secrets. Snapshot (before runtime effects) reads the current root-owned markers, canonical cache, custom allow/deny state and prior registry, verifies exact owned fragment bytes and active Unbound DNS health. It validates the prospective fragment using the staged gateway addresses. The snapshot is compact: source policy hash, old/new canonical fragment hashes, old/new gateway lists and previous mode/ownership, so it remains below the runner's 1 MiB opaque snapshot cap even for a large blocklist.

Apply uses the current trusted on-disk cache/custom lists, verifies policy and original file still match, then atomically publishes only the canonical owned fragment preserving ownership/mode. It requires actual typed Unbound reload/health and blocked-domain NXDOMAIN proof, then verifies installed bytes. No external blocklist fetch is required for AWG changes. An unchanged fragment is health-checked without needless reload. Disabled adblock is an explicit no-op, even when Unbound is active.

After rollback restores the old registry, a fresh adapter instance re-renders the exact prior bytes using the durable compact receipt; mismatched policy, changed source, malformed/symlink file or conflicting external edit fails closed. It restores only its own fragment and confirms the previous resolver state/blocked domain. A previously enabled but unhealthy resolver or already-drifted fragment is not silently reconciled during AWG mutation; the DNS repair controller must fix it first.

Three fixture test groups passed including actual typed UnboundRuntime fake command/local DNS behavior, staged-new gateway despite registry-last publication, independent recovery, DNS failure rollback, disabled no-op and unmanaged drift refusal. Platform race test passed. No actual network calls or external service changes; production permit remains closed.
