# Embedded UI font provenance and candidate notices

Not a license determination. Exact upstream notice texts are kept under `docs/licenses/ui`. The existing dashboard face bytes are now separated into a private `font-component/` candidate (no font replacements, no extra font binaries). Corresponding-source and combined-work obligations require independent review before a public binary release.


Historically `internal/ui/ui.go` embedded the whole `assets` and `templates` tree; the public dashboard font bytes were therefore also embedded in the native executable. That embedding has been removed as described below. `fc-scan`/FontTools identify the current dashboard WOFF2 pair as URW Gothic Book and Demi, Version 1.00, `(URW)++,Copyright 2014 by (URW)++ Design & Development`. Existing dashboard notices identify URW Base 35 under AGPL-3 with a PostScript/PDF embedding exception, not an unrestricted webfont or MIT grant. Treat the font separately from MIT project code, and review whether embedding/combined work and AGPL obligations require additional steps; do not make a blanket MIT claim for embedded assets.

The local original OTFs are exact matches for the official upstream [20200910 tag fonts tree](https://github.com/ArtifexSoftware/urw-base35-fonts/tree/20200910/fonts), tag commit `c15105598aa7eb256b1ebfcecd3d078801521e73`, root tree `c35a2b237e840a22945d6b24ee26aaec51eb8d67`, and exact fonts subtree `cfd0adc62b2b4efafe7a35ad63c1eefc8d7da10b` (independently verified by an anonymous official Git fetch). Debian packages the same upstream release as [fonts-urw-base35 20200910-7](https://sources.debian.org/src/fonts-urw-base35/20200910-7/). Git blob and SHA-256 checks:

| Source path | Git blob SHA-1 | Exact binary SHA-256 |
| --- | --- | --- |
| `fonts/URWGothic-Book.otf` | `70dcc99031a1628bdca3bd2366b3cf8e130692cd` | `04318316cee29950805110c9c8949eea189ef5575132881f4d4d7e03e5299903` |
| `fonts/URWGothic-Demi.otf` | `14a4d40a8f4f7e24edfda6cdde4ad9a1a258911e` | `5b009410cf5231dcb1e45b155c1afedcfc63d82042fd8c414d0dd7705c9fbbae` |
| `LICENSE` (also `fonts/LICENSE`) | `be2a63ec4dead6b480b6de5fac58c74f88629695` | `772b1b47eead8722156abaed483154e1dd1137e7035290550cea6444192a2e3f` |
| `COPYING` (also `fonts/COPYING`) | `dba13ed2ddf783ee8118c6a581dbf75305f816a3` | `57c8ff33c9c0cfc3ef00e650a1cc910d7ee479a8bc509f6c9209a7c2a11399d6` |

`verify-dashboard-fonts.py` is an in-memory deterministic recipe/check: pinned source OTF + FontTools 4.57.0/Brotli 1.1.0, `recalcTimestamp=False`, `head.modified=3873776629`, `flavor='woff2'`. Both output files are byte-identical to the existing release fonts, not a visual approximation. No generated font file retained. See `scripts/verify-dashboard-fonts.py` and the pinned output hashes in the verifier.

Release option preserving visual exactly: confirm appropriate corresponding-source materials from upstream exact release including preferred source form for font modifications, license and notices, conversion tooling recipe and provenance. Supply them alongside distribution under applicable font license; make required source offer/access visible from UI if applicable. Retain original copyright and font license. Do not rely solely on a public link or the PostScript/PDF exception to claim compliance. If this path cannot be reviewed/confirmed, substitute a permitted OFL font only after the user approves any visual changes and UI screenshot/layout tests pass; do not call substitute pixel-identical.

The Manrope WOFF2 files report Version 4.504, Copyright 2019 The Manrope Project Authors (https://github.com/sharanda/manrope); the JetBrains Mono pair reports Version 2.211, Copyright 2020 The JetBrains Mono Project Authors (https://github.com/JetBrains/JetBrainsMono), with SIL OFL URLs in the fonts' metadata. The exact historical OFL notices are included in docs/licenses/ui; retain embedded metadata and document the font-source/subset origin separately. Official Google Fonts Manrope v4.504 commit `8f9a401dbb3793e0d1264b15d96aa253f05280f5` explicitly identifies the version; current Manrope notice has a 2018 copyright and updated URL, so keep the pinned historical text and existing embedded attribution. JetBrains Mono v2.211 official Google Fonts commit `2e05c1cf00a6e4f40a4b931600a90881c26e15cd` expressly identifies this version. Its OFL notice is byte-identical to current Google Fonts OFL; `OFL-JetBrainsMono-2.211.txt` SHA-256 `b2fe5e8987594e9ffd1d2ca52a2f5d73eb8335243893c5d6254b5ad69269591d`. `OFL-Manrope-4.504.txt` SHA-256 `e01b637272e0cbdfb240184dd98ea5cc671556d9894dae2668d92ab2c906787c`. Historical notices are from the matching upstream version commits, although the exact WOFF2 subsetting provenance remains to be documented. Verify Reserved Font Name restrictions if changes go beyond permitted format/subsetting transformations. The flag-icon assets already carry MIT `LICENSE.flag-icons` (Panayiotis Lipiridis). Identify source/license of remaining glyphs and `granny.gif` before claiming the entire embedded UI is compliant. Native Go module vendor files already contain LICENSE and grpc NOTICE; preserve these and the relevant Go runtime notice in any binaries/source build.


## Obtaining the exact upstream materials (release maintainer procedure, no automatic fetch)

Primary sources: [official upstream README for tag 20200910](https://github.com/ArtifexSoftware/urw-base35-fonts/blob/20200910/README.md), [Debian source package 20200910-7](https://packages.debian.org/source/bookworm/fonts-urw-base35) and [Debian's exact font directory](https://sources.debian.org/src/fonts-urw-base35/20200910-7/fonts/). The full official [pinned source archive](https://codeload.github.com/ArtifexSoftware/urw-base35-fonts/tar.gz/refs/tags/20200910) is 11,190,093 bytes, SHA-256 `e0d9b7f11885fdfdc4987f06b2aa0565ad2a4af52b22e5ebf79e1a98abd0ae2f`; all 171 archive members were independently verified against the exact Git tree blob hashes and modes, including both OTFs and exact LICENSE/COPYING. The private evidence includes this full archive, exact Git tree manifest, the Gothic family OTF, TTF, ASCII PostScript Type1 `.t1` and AFM materials, and a deterministic generation/verification recipe. The upstream release provides Type 1, OTF, TTF and AFM files. The reviewed package tree does not establish additional editable authoring formats (such as SFD/UFO). The exact OTFs above are the verified inputs actually used for the WOFF2 conversion; this is narrower than a conclusion that the identified inputs discharge every AGPL corresponding-source obligation.

In a clean developer checkout outside the Onyx source/release directory, obtain the official tag archive, verify the `fonts` tree ID and individual OTF/license hashes above, **or** use Debian Bookworm signed source-package metadata (configure its official `deb-src` repository and validate archive signature/trust first), then obtain the exact source version:

```sh
# In an isolated source-review directory, no server install:
apt-get source fonts-urw-base35=20200910-7
# apt checks authenticated repository metadata/archive checksums;
# verify source extraction and exact font SHA-256 separately as above.
/usr/bin/python3 /path/to/Onyx-Panel/scripts/verify-dashboard-fonts.py \
  /path/to/fonts-urw-base35-20200910/fonts \
  /path/to/Onyx-Panel/font-component
```

The reproducibility verifier requires FontTools 4.57.0 and Brotli 1.1.0, verifies both approved input OTF hashes and both existing WOFF2 output hashes, and performs the conversion entirely in memory. It deliberately refuses any mismatch and does not download, rewrite, or redistribute font data. Obtain these exact tool versions from independently verified licensed distributions. For a future approved binary distribution, preserve the complete corresponding sources in the applicable preferred form, notice texts and conversion recipe, and fulfill any required source delivery/offer and installation-information requirements. Document the reviewed source archive integrity, how recipients get it, and independent license review of combined/embedded deployment under the AGPL. The original source distribution has explicit AGPL-3 terms and a document embedding exception; the MIT Onyx project license is **not** a substitute, and the stated PDF/PostScript exception does not establish an exception for WOFF2 served by a web application. Until that separate review resolves these questions, no public binary or stable release is authorized. This procedure never fetches or restores the unlicensed historical Telegram WEB relay.

## Optional separation of webfont distribution from native binary (design unchanged)

Implemented for the native application and private source/candidate fixture staging. This is an engineering aid only; no legal or production qualification implied. `internal/ui/ui.go` now uses an explicit allowlist excluding the two dashboard WOFF2 assets. `internal/ui/assets.go` still serves the identical immutable per-file bytes through existing `/<panel>/__font/<name>` routes.

1. **Implemented:** the `go:embed` allowlist includes the existing app assets, OFL fonts and templates, never the two URW Gothic dashboard WOFF2 files. Existing font URLs, CSS rules, weight ranges, caching and immutable ETags are unchanged.
2. **Implemented:** renderer startup admits only pinned external bytes in a fixed root-owned component directory (or explicitly isolated fixture root); missing/corrupt/unsafe files reject both startup and candidate readiness, with no silent fallback or remote download.
3. **Pending public redistribution review:** deliver the two WOFF2 assets as a separately identified AGPL component, not a generic MIT binary source entry. The component may be prepared from authenticated upstream materials using the reproducibility recipe; preserve copyright, licenses and applicable corresponding-source materials/offer. Direct lawful operator acquisition does not eliminate web-serving obligations. Package separation alone is not proof of legal aggregation or compliance.
4. **Implemented in private candidate/fixture staging:** signed fresh asset declarations stage exact WOFF2 bytes transactionally; legacy migration prechecks separately provisioned exact assets before quiescing. The active root and old state remain untouched when required inputs are absent. Actual production update/rollback qualification still remains; no public installer is authorized.
5. **Verified locally:** app/UI race tests retain the previous golden HTML, CSS and font route semantics. A rebuilt native executable contains neither complete WOFF2 byte sequence; actual isolated HTTP responses return both exact pinned bytes/ETags (GET, HEAD, 304), and absent/corrupt assets reject `--check-config`. External visual screenshot/layout and production qualification remain separate. The old embedded binary stays private; this path is not a resolution of other third-party assets or legal review.


### Native provider and isolated test procedure

`internal/ui/dashboard_fonts.go` loads only these immutable component files, from the fixed path `/usr/local/share/onyx-panel/fonts` under the selected root (no environment override, download, alternate font or embedded fallback):

| Asset | Size | SHA-256, also the immutable route ETag |
| --- | ---: | --- |
| `dashboard-sans-normal.woff2` | 53512 | `43a9849d3ae4e9e76d48a3f183293bb61c4fdcee4cb3adcd2244a310df469dc8` |
| `dashboard-sans-semibold.woff2` | 53264 | `d54c21d9b4e267f10998803d5707e47232e61fef55a1778d47d445df4e759345` |

When root is `/`, each directory and file is checked for root UID 0 ownership and no group/other write permissions, opened descriptor-relative with no symbolic links; files must be regular, single-link, pinned size/digest and stable during read. The separate qualified installer stages root:root directories (0755) and files (0644). Explicit isolated roots use their effective UID and the same fixed relative directory. `app.New` and `ValidateCandidate` both refuse missing, corrupt or unsafe component bytes. Cached bytes remain immutable for the running renderer even if an operator later replaces a file; another startup must revalidate the component. The URLs, CSS, weight ranges, cache control, SHA ETags, HEAD and conditional responses are unchanged. Existing browsers can continue using their approved cached identical bytes.

Source-only native builds do **not** require the dashboard font component to compile. Full UI/application tests deliberately require the exact verified original pair supplied separately at `font-component/` in the developer checkout; the private checkout's previously authorized pair was moved there, not duplicated or embedded. Missing inputs cause a clear error, not skipped tests and not a different visual design. Do not mix the separate pending AGPL component or corresponding-source files into a generic MIT binary package. Make those materials available under the applicable license and independent review as required before public distribution.

For an explicitly disposable native preview, initialize state as usual, then stage the already supplied exact pair (this example only copies approved existing bytes into the newly created temporary fixture; it does not install a production panel):

```sh
root=$(mktemp -d)
printf '%s\n' 'fixture-only-password' | ./onyx-panel --root "$root" --init-local
python3 scripts/stage-dashboard-font-fixture.py ./font-component "$root"
./onyx-panel --root "$root" --domain fixture.example --check-config
# Run only the isolated preview, using a local free loopback port if desired:
./onyx-panel --root "$root" --domain fixture.example --listen 127.0.0.1:18090
```

The fixture staging script checks both pins, refuses symbolic paths and never overwrites different files, fetches anything or stages into `/`. The signed fresh installer stages the separate exact asset component transactionally; legacy migration requires independently verified, already provisioned fonts before service quiescing. Production qualification and public redistribution/legal conclusions remain separate gates. Prior installations' font bytes and all other site/state assets remain preserved until migration and rollback checks succeed.
