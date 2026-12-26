package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const (
	WebRelayArtifactPath  = "bin/onyx-web-relay"
	WebRelayInstallPath   = "/usr/local/bin/tproxy-server"
	WebRelayStatePath     = "/var/lib/onyx-web-relay"
	WebRelayTokenKeyPath  = WebRelayStatePath + "/token.key"
	WebRelayCommandModule = "github.com/xCodeOn/Onyx-Panel/next/cmd/onyx-web-relay"
	webRelayRootModule    = "github.com/xCodeOn/Onyx-Panel/next"

	// Only the installed historical binary is identified here. No historical
	// relay binary, source archive, or executable installer is redistributed.
	LegacyWebRelaySHA256           = "5265aad5c26f88e1029ae5065017e628e1b6d62e15f95d559d1e2f2e79aaebe8"
	legacyWebRelayArchiveSHA256    = "a5be20394fc01ce1cc985fd6469fff768fc45be94d24e2fa64676c12b48318"
	WebRelayInstallNative          = "install-native"
	WebRelayPreserveLegacy         = "preserve-legacy"
	WebRelayQualificationFile      = "web-relay-qualification.json"
	WebRelayQualificationSignature = "web-relay-qualification.sig"
	maxWebRelaySize                = 128 << 20
)

func legacyRelayArtifactName(path string) bool {
	// Reject historical relay payload names even under public-docs folders.
	// This is an allowlist/package safeguard, not a content-provenance oracle.
	lower := strings.ToLower(filepath.ToSlash(path))
	for _, v := range strings.Split(lower, "/") {
		if strings.HasPrefix(v, "tproxy-server") || strings.HasPrefix(v, "tproxy_server") {
			return true
		}
	}
	return false
}

func legacyRelayArtifact(a update.Artifact) bool {
	return legacyRelayArtifactName(a.Path) || a.SHA256 == LegacyWebRelaySHA256 || a.SHA256 == legacyWebRelayArchiveSHA256
}

func exactWebRelayArtifact(m update.Manifest) (update.Artifact, error) {
	var a update.Artifact
	for _, v := range m.Files {
		if legacyRelayArtifact(v) {
			return a, errors.New("historical WEB relay payload is not distributable")
		}
		if v.Path == WebRelayArtifactPath {
			if a.Path != "" {
				return a, errors.New("duplicate native WEB relay")
			}
			a = v
		}
	}
	if a.Path == "" || a.Mode != 0755 || a.Service != "" || a.Size <= 0 || a.Size > maxWebRelaySize || !relayDigestValid(a.SHA256) || a.SHA256 == LegacyWebRelaySHA256 {
		return update.Artifact{}, errors.New("exact native WEB relay artifact is missing or invalid")
	}
	return a, nil
}

func relayDigestValid(v string) bool {
	return hashValid(v) && strings.ToLower(v) == v && strings.Trim(v, "0") != ""
}

var nativeGoToolchainRE = regexp.MustCompile(`^go1\.[0-9]+\.[0-9]+$`)

// verifyNativeWebRelayArtifact validates the exact signed bytes and native
// build metadata without executing a package-supplied binary. This identifies
// build format and toolchain; it does not confer provenance or prove protocol
// parity. Independent release qualification must attest the reproducible hash.
func verifyNativeWebRelayArtifact(ctx context.Context, source update.DirectoryFetcher, a update.Artifact) (string, error) {
	checked, err := exactWebRelayArtifact(update.Manifest{Files: []update.Artifact{a}})
	if err != nil {
		return "", err
	}
	f, err := source.Open(ctx, checked)
	if err != nil {
		return "", err
	}
	defer f.Close()
	r, ok := f.(io.ReaderAt)
	if !ok {
		return "", errors.New("native relay random access unavailable")
	}
	h := sha256.New()
	n, err := io.Copy(h, &contextLegacyReader{ctx: ctx, r: io.LimitReader(f, checked.Size+1)})
	if err != nil || n != checked.Size || hex.EncodeToString(h.Sum(nil)) != checked.SHA256 || ctx.Err() != nil {
		return "", errors.New("native relay artifact digest mismatch")
	}
	image, err := elf.NewFile(io.NewSectionReader(r, 0, checked.Size))
	if err != nil {
		return "", errors.New("native relay is not an ELF binary")
	}
	defer image.Close()
	if image.Class != elf.ELFCLASS64 || image.Machine != elf.EM_X86_64 || image.Data != elf.ELFDATA2LSB || (image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) {
		return "", errors.New("unexpected native relay architecture")
	}
	for _, p := range image.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return "", errors.New("native relay must be static")
		}
	}
	bi, err := buildinfo.Read(io.NewSectionReader(r, 0, checked.Size))
	if err != nil || bi.Path != WebRelayCommandModule || bi.Main.Path != webRelayRootModule || !nativeGoToolchainRE.MatchString(bi.GoVersion) {
		return "", errors.New("unexpected native relay Go command/build identity")
	}
	settings := map[string]string{}
	for _, v := range bi.Settings {
		if _, exists := settings[v.Key]; exists {
			return "", errors.New("duplicate native build setting")
		}
		settings[v.Key] = v.Value
	}
	for k, want := range map[string]string{"GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1", "CGO_ENABLED": "0", "-trimpath": "true", "-buildmode": "exe"} {
		if settings[k] != want {
			return "", errors.New("native relay build settings are not reproducible release profile")
		}
	}
	for k := range settings {
		if strings.HasPrefix(k, "vcs.") {
			return "", errors.New("native relay includes non-reproducible VCS build stamp")
		}
	}
	return bi.GoVersion, nil
}

// WebRelayQualification is an independent receipt bound to one exact signed
// release, built relay bytes and toolchain. RebuildSHA256 attests an independent
// reproducible build; a second signature cannot be fabricated from the release
// signing key. Existing legacy migration only permits preserve-legacy here;
// replacement/restart needs a separately qualified supervised transaction.
type WebRelayQualification struct {
	Format        int      `json:"format"`
	Scope         string   `json:"scope"`
	ReleaseID     string   `json:"release_id"`
	Source        string   `json:"source"`
	Target        string   `json:"target"`
	Action        string   `json:"action"`
	NativeSHA256  string   `json:"native_sha256"`
	RebuildSHA256 string   `json:"rebuild_sha256"`
	Toolchain     string   `json:"toolchain"`
	LegacySHA256  string   `json:"legacy_sha256,omitempty"`
	Passed        []string `json:"passed"`
}

// RequiredWebRelayQualifications returns exact separately reviewed behavioral
// and distribution categories for this artifact, not a proof of their passage.
func RequiredWebRelayQualifications() []string {
	return []string{
		"bootstrap-and-auth", "https", "https-lanes", "websocket", "websocket-lanes",
		"stream-isolation-flow-reconnect", "backend-accounting", "browser-bridge",
		"actual-telegram-clients-and-tls-caddy", "resource-and-security-bounds",
		"install-and-service-rollback", "source-license-provenance",
	}
}
func validWebRelayPassed(v []string) bool {
	want := RequiredWebRelayQualifications()
	if len(v) != len(want) {
		return false
	}
	set := map[string]bool{}
	for _, x := range v {
		if set[x] {
			return false
		}
		set[x] = true
	}
	for _, x := range want {
		if !set[x] {
			return false
		}
	}
	return true
}

func VerifyWebRelayQualification(raw, sig []byte, key ed25519.PublicKey, releaseID, from, to, digest, toolchain, action string) error {
	if len(raw) == 0 || len(raw) > 64<<10 || len(sig) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, raw, sig) {
		return errors.New("independent WEB relay qualification signature invalid")
	}
	var q WebRelayQualification
	if json.Unmarshal(raw, &q) != nil {
		return errors.New("invalid WEB relay qualification")
	}
	canonical, e := json.Marshal(q)
	if e != nil || !bytes.Equal(raw, canonical) || q.Format != 1 || q.Scope != ScopeProduction || !validWebRelayPassed(q.Passed) ||
		!relayDigestValid(q.ReleaseID) || q.ReleaseID != releaseID || q.Source != from || !versionPattern.MatchString(q.Target) || q.Target != to ||
		!relayDigestValid(q.NativeSHA256) || q.NativeSHA256 != digest || q.RebuildSHA256 != q.NativeSHA256 || q.NativeSHA256 == LegacyWebRelaySHA256 ||
		!nativeGoToolchainRE.MatchString(q.Toolchain) || q.Toolchain != toolchain || q.Action != action {
		return errors.New("WEB relay qualification does not match exact release and independent rebuild")
	}
	switch q.Action {
	case WebRelayInstallNative:
		if q.Source != SourceFresh || q.LegacySHA256 != "" {
			return errors.New("fresh relay qualifier has legacy state")
		}
	case WebRelayPreserveLegacy:
		if q.Source != LegacyVersion || q.LegacySHA256 != LegacyWebRelaySHA256 {
			return errors.New("legacy relay preservation must bind exact original")
		}
	default:
		return errors.New("WEB relay replacement transaction not qualified")
	}
	return nil
}

// verifyOfflineWebRelayQualification only reads the independent receipt next
// to the signed package. No root-owned receipt is inferred from package data.
func verifyOfflineWebRelayQualification(dir string, key ed25519.PublicKey, id, from, to, digest, toolchain, action string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return errors.New("absolute offline WEB relay package required")
	}
	parent := filepath.Dir(dir)
	raw, e := trustedRootFile(filepath.Join(parent, WebRelayQualificationFile), 64<<10)
	if e != nil {
		return errors.New("independent WEB relay qualification receipt required")
	}
	sig, e := trustedRootFile(filepath.Join(parent, WebRelayQualificationSignature), ed25519.SignatureSize)
	if e != nil {
		return errors.New("independent WEB relay qualification signature required")
	}
	return VerifyWebRelayQualification(raw, sig, key, id, from, to, digest, toolchain, action)
}

// The preserve-only operation rechecks under the shared host installer lock.
func verifyLegacyRelayPreservation(ctx context.Context, f update.DirectoryFetcher, m update.Manifest, id string, key ed25519.PublicKey) error {
	relay, e := exactWebRelayArtifact(m)
	if e != nil {
		return e
	}
	toolchain, e := verifyNativeWebRelayArtifact(ctx, f, relay)
	if e != nil {
		return e
	}
	if e = verifyOfflineWebRelayQualification(f.Directory, key, id, LegacyVersion, m.Version, relay.SHA256, toolchain, WebRelayPreserveLegacy); e != nil {
		return e
	}
	legacy, e := preflightBinary(WebRelayInstallPath, LegacyWebRelaySHA256, maxWebRelaySize)
	if e != nil {
		return errors.New("installed legacy WEB relay does not match preserved qualification")
	}
	return legacy.Close()
}
