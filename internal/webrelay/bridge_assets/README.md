# Onyx WEB bridge (independent implementation)

The emitted self-contained `carrier.js` is original MIT code. Functional compatibility references are the pinned public interface documentation recorded in [WEB-RELAY-FUNCTIONAL-SPEC.md](../../../docs/WEB-RELAY-FUNCTIONAL-SPEC.md), not the external relay implementation. No external JavaScript, media, fonts, or code are included in the bridge response.

Both native WebView (JSON string controls, complete binary frames) and numeric loopback parent MessagePort (object controls, complete carrier batches) are supported. The generated bridge has a fresh inline nonce and exact-origin network policy. Ordinary static landing responses retain Onyx's separate opaque sandbox. Front proxies must preserve the relay's per-response policy rather than overwrite bridge CSP. Custom private public-app upstreams retain their own ordinary request/response semantics; transport auth classification is the responsibility of the relay before delegation.

The static operator site is loaded as a bounded immutable snapshot at initialization. The Onyx editor atomically replaces root-level files and immediately GET-verifies its publication. This implementation deliberately extends the frozen startup-only static contract with root-directory generation detection and a whole-tree atomic snapshot refresh. A symlink, hard link, special file, missing index, over-capacity tree, or unstable generation cannot replace the last verified snapshot. Changing files in place or editing nested directories independently of the Onyx editor still requires a normal operator reload. This preserves current Onyx editor functionality without restarting active WEB sessions.

Tests:

- `node --test internal/webrelay/bridge_assets/carrier.test.cjs` (from the module root): deterministic isolated mock native/MessagePort bindings and HTTP/WS servers; all four modes, delayed creation/CLOSE, queue cap, retry and configured limits.
- `go test ./internal/webrelay -run 'TestBridge'`: pure Go coverage for exact capability vectors, secure generated HTML/CSP, ordinary site/upstream and static publication reload.
- `ONYX_BRIDGE_BROWSER_TEST=1 CHROMIUM=/path/to/chromium go test ./internal/webrelay -run TestBridgeChromiumOptIn`: actual Chromium with generated response headers, intercepted synthetic HTTP relay and both boundaries.
- `ONYX_BRIDGE_REAL_BROWSER_TEST=1 CHROMIUM=/path/to/chromium go test ./internal/webrelay -run TestBridgeChromiumRealCandidateOptIn`: actual Chromium, actual candidate Go TLS listener, real numeric-loopback HTTP parent, synthetic TCP echo backends, all four modes and both boundaries. Only this fixture uses a browser SPKI allowlist scoped to the ephemeral Go test certificate and browser DNS mapping for the isolated fixture hostname. It does not relax real client security, install a certificate, access an external Telegram service, or use a production host.

The browser fixtures do not qualify real Telegram desktop/mobile WebView process bindings, public CA/ACME, or real stock MTProxy in production.
