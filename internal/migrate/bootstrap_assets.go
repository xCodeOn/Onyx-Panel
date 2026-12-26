package migrate

import (
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

// CoreAsset describes a frozen baseline artifact and approved target path.
// HashAlgorithm names the separate baseline pin, where available. A signed
// release manifest still binds every complete artifact by SHA-256.
type CoreAsset struct {
	Name              string   `json:"name"`
	BundlePath        string   `json:"bundle_path"`
	TargetPath        string   `json:"target_path,omitempty"`
	ArchiveMember     string   `json:"archive_member,omitempty"`
	BaselineVersion   string   `json:"baseline_version,omitempty"`
	HashAlgorithm     string   `json:"hash_algorithm,omitempty"`
	Hash              string   `json:"hash,omitempty"`
	InstallMode       uint32   `json:"install_mode,omitempty"`
	Owner             string   `json:"owner,omitempty"`
	Group             string   `json:"group,omitempty"`
	AdditionalMembers []string `json:"additional_members,omitempty"`
	BaselineSHA256    string   `json:"baseline_sha256,omitempty"`
}

func BootstrapCoreAssets(tuicDigest string) []CoreAsset {
	assets := []CoreAsset{
		{Name: "Native panel", BundlePath: "bin/onyx-panel", TargetPath: NativePanelBinary, ArchiveMember: "", BaselineVersion: "", HashAlgorithm: "", Hash: ""},
		{Name: "Native updater", BundlePath: "bin/onyx-updater", TargetPath: NativeUpdaterBinary, ArchiveMember: "", BaselineVersion: "", HashAlgorithm: "", Hash: ""},
		{Name: "Native host helper", BundlePath: "bin/onyx-helper", TargetPath: "/opt/onyx-next/current/bin/onyx-helper"},
		{Name: "Pinned relay source", BundlePath: "assets/tproxy-server-52a5feb.tar.gz", TargetPath: "", ArchiveMember: "", BaselineVersion: "52a5feb7fac38f68da5afef9cedd9b3bfc8473ca", HashAlgorithm: "sha256-uncompressed-tar", Hash: "af065b07c532236d6576edb7ed7f14f2fabc46b8029a75627f1a1e00cc132c9a"},
		{Name: "Caddy", BundlePath: "assets/caddy_2.11.4_linux_amd64.tar.gz", TargetPath: "/usr/local/bin/caddy", ArchiveMember: "caddy", BaselineVersion: "2.11.4", HashAlgorithm: "sha512", Hash: "8220d1f013b6f27510247b2360c9e0ca9f018feebd82515f07635318b34ff9777ccc8fd0b6e6f2486ce3a33fe389fbb7db12d05baa474f4587509fb4f5ebf1c9"},
		{Name: "MTProto", BundlePath: "assets/mtproto-proxy-linux-amd64", TargetPath: "/opt/MTProxy/objs/bin/mtproto-proxy", ArchiveMember: "", BaselineVersion: "f36d8af769ffaeac36978d38c2c0f6d1104c2137", HashAlgorithm: "sha256", Hash: "fe65da66fefc2501f7d7958044b222b313da25e7a025aa0df6a5236d14fa893a"},
		{Name: "Relay", BundlePath: "assets/tproxy-server-linux-amd64", TargetPath: "/usr/local/bin/tproxy-server", ArchiveMember: "", BaselineVersion: "52a5feb7fac38f68da5afef9cedd9b3bfc8473ca", HashAlgorithm: "sha256", Hash: "5265aad5c26f88e1029ae5065017e628e1b6d62e15f95d559d1e2f2e79aaebe8"},
		{Name: "Telegram public proxy config", BundlePath: "assets/mtproxy/proxy-secret", TargetPath: "/etc/mtproxy/proxy-secret", ArchiveMember: "", BaselineVersion: "", HashAlgorithm: "", Hash: ""},
		{Name: "Telegram public multi config", BundlePath: "assets/mtproxy/proxy-multi.conf", TargetPath: "/etc/mtproxy/proxy-multi.conf", ArchiveMember: "", BaselineVersion: "", HashAlgorithm: "", Hash: ""},
		{Name: "Xray", BundlePath: "assets/Xray-linux-64.zip", TargetPath: "/opt/onyx-panel/xray/xray", ArchiveMember: "xray", BaselineVersion: "26.7.28", HashAlgorithm: "sha256", Hash: "8195d909f1109b8f3d99eefe401a3c451d7bf4af71f24d3815420f77e5dd2a40"},
		{Name: "OpenFlux", BundlePath: "assets/OpenFlux-linux-amd64", TargetPath: "/opt/onyx-panel/openflux/openflux", ArchiveMember: "", BaselineVersion: "1.0.0", HashAlgorithm: "sha256", Hash: "c90cb197e4ba7c288a55e864f707f53dc82695c6f66ebc42418aba5e05ad7d58"},
		{Name: "AmneziaWG", BundlePath: "assets/amneziawg-go-linux-amd64", TargetPath: "/usr/local/bin/amneziawg-go", ArchiveMember: "", BaselineVersion: "v3.1.30260828", HashAlgorithm: "sha256", Hash: "9b8912d203ba7142c1957913047bb9efd6e02c173c1f3bf852c652b16aada60f"},
		{Name: "AWG tools", BundlePath: "assets/awg-linux-amd64", TargetPath: "/usr/local/bin/awg", ArchiveMember: "", BaselineVersion: "v3.1.30260812", HashAlgorithm: "sha256", Hash: "23d29323258166183eeeb288c1f9f08b879f3707e54591b1bfb2402413f6d8d8"},
		{Name: "AWG quick", BundlePath: "assets/awg-quick-linux-amd64", TargetPath: "/usr/local/bin/awg-quick", ArchiveMember: "", BaselineVersion: "v3.1.30260812", HashAlgorithm: "sha256", Hash: "f4bb0f5d63665ade87f0cb9f2185c43515cff09868637eb311f98f65a318722c"},
		{Name: "TUIC stats-enabled verified core", BundlePath: "assets/sing-box-stats-linux-amd64", TargetPath: TUICCorePath, ArchiveMember: "", BaselineVersion: "1.14.11", HashAlgorithm: "sha256", Hash: tuicDigest},
	}
	for i := range assets {
		a := &assets[i]
		switch a.Name {
		case "Caddy":
			a.BaselineSHA256 = "527fbf917c39189a1e3b31d34fa955601680b2d5c8055d2a87b8b9588dec7bb9"
		case "Pinned relay source":
			a.BaselineSHA256 = "a5be20394fc01ce1cc985fd6469fff768fc45be94d24e7e2fa64676c12b48318"
		}

		if a.TargetPath != "" {
			a.InstallMode = 0755
			a.Owner = "root"
			a.Group = "root"
			if a.TargetPath == "/etc/mtproxy/proxy-secret" || a.TargetPath == "/etc/mtproxy/proxy-multi.conf" {
				a.InstallMode = 0640
				a.Group = "mtproxy"
			}
		}
		if a.Name == "Xray" {
			a.AdditionalMembers = []string{"geoip.dat", "geosite.dat"}
		}
	}
	return assets
}

type BootstrapBundleReport struct {
	ReleaseID         string   `json:"release_id"`
	Version           string   `json:"version"`
	Missing           []string `json:"missing"`
	PinsVerified      int      `json:"pins_verified"`
	FilesVerified     int      `json:"files_verified"`
	ProductionAllowed bool     `json:"production_allowed"`
	XrayCoreSHA256    string   `json:"xray_core_sha256,omitempty"`
}

func verifyBootstrapAsset(ctx context.Context, source update.DirectoryFetcher, a update.Artifact, pin CoreAsset) error {
	r, e := source.Open(ctx, a)
	if e != nil {
		return e
	}
	defer r.Close()
	// Stream at most signed size+1; the signed release hash always covers the
	// exact compressed/payload object. Baseline tar pin additionally covers
	// decompression with an independent expansion cap.
	h := sha256.New()
	h512 := sha512.New()
	limited := &io.LimitedReader{R: r, N: a.Size + 1}
	tee := io.TeeReader(limited, io.MultiWriter(h, h512))
	if pin.HashAlgorithm == "sha256-uncompressed-tar" {
		gz, e := gzip.NewReader(tee)
		if e != nil {
			return errors.New("invalid pinned tar gzip")
		}
		rawHash := sha256.New()
		n, e := io.Copy(rawHash, io.LimitReader(gz, 512<<20+1))
		closeErr := gz.Close()
		if e != nil || closeErr != nil || n > 512<<20 || hex.EncodeToString(rawHash.Sum(nil)) != pin.Hash {
			return errors.New("pinned uncompressed tar digest mismatch")
		}
	}
	// Count all compressed bytes, including unread trailer. For gzip path the
	// reader above already hashed consumed bytes; verify signed byte count
	// and digest, not only the compressed baseline digest.
	if _, e = io.Copy(io.Discard, tee); e != nil {
		return e
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if (a.Size+1-limited.N) != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return errors.New("signed artifact digest mismatch")
	}
	if pin.BaselineSHA256 != "" && a.SHA256 != pin.BaselineSHA256 {
		return errors.New("frozen SHA256SUMS mismatch")
	}
	if pin.HashAlgorithm == "sha256" && a.SHA256 != pin.Hash {
		return errors.New("frozen artifact digest mismatch")
	}
	if pin.HashAlgorithm == "sha512" && hex.EncodeToString(h512.Sum(nil)) != pin.Hash {
		return errors.New("frozen archive digest mismatch")
	}
	return nil
}

// VerifyBootstrapBundle is a read-only check of explicit signed offline
// inputs. It does not extract archives, run binaries, install or authorize
// distribution. Unknown extra files remain outside generated state.
func VerifyBootstrapBundle(ctx context.Context, dir string, s update.SignedManifest, key ed25519.PublicKey, tuicDigest string, xrayDigest ...string) (BootstrapBundleReport, error) {
	p := BootstrapBundleReport{Missing: []string{}}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !hashValid(tuicDigest) {
		return p, errors.New("absolute offline bundle and approved TUIC digest required")
	}
	if len(xrayDigest) > 1 || len(xrayDigest) == 1 && (!hashValid(xrayDigest[0]) || strings.ToLower(xrayDigest[0]) != xrayDigest[0] || strings.Trim(xrayDigest[0], "0") == "") {
		return p, errors.New("invalid approved Xray digest")
	}
	manifest, id, err := s.Verify(key)
	if err != nil {
		return p, err
	}
	p.ReleaseID = id
	p.Version = manifest.Version
	byPath := map[string]update.Artifact{}
	for _, a := range manifest.Files {
		byPath[a.Path] = a
	}
	source := update.DirectoryFetcher{Directory: dir}
	known := map[string]bool{}
	for _, pin := range BootstrapCoreAssets(tuicDigest) {
		known[pin.BundlePath] = true
		a, ok := byPath[pin.BundlePath]
		if !ok {
			p.Missing = append(p.Missing, pin.BundlePath)
			continue
		}
		if pin.BaselineSHA256 != "" && a.SHA256 != pin.BaselineSHA256 {
			return p, fmt.Errorf("signed asset does not match frozen SHA256SUMS: %s", pin.Name)
		}
		if pin.HashAlgorithm == "sha256" && a.SHA256 != pin.Hash {
			return p, fmt.Errorf("signed asset does not match frozen pin: %s", pin.Name)
		}
		if err = verifyBootstrapAsset(ctx, source, a, pin); err != nil {
			return p, fmt.Errorf("offline asset verification failed: %s", pin.Name)
		}
		if pin.Name == "Xray" {
			p.XrayCoreSHA256, err = verifiedXrayArchiveMember(ctx, source, a)
			if err != nil {
				return p, errors.New("verified Xray executable archive member invalid")
			}
			if p.XrayCoreSHA256 != XrayVerifiedBaselineBinarySHA256 || len(xrayDigest) == 1 && p.XrayCoreSHA256 != xrayDigest[0] {
				return p, errors.New("independently approved Xray executable digest differs from pinned archive")
			}
		}
		p.FilesVerified++
		if pin.HashAlgorithm != "" {
			p.PinsVerified++
		}
	}
	// Fresh offline releases must never carry host-specific state or secrets.
	// Only the explicit asset contract and supplementary public docs/licenses
	// are accepted; all extra accepted files are verified too.
	for _, a := range manifest.Files {
		if known[a.Path] {
			continue
		}
		lower := strings.ToLower(a.Path)
		public := a.Path == "README.md" || a.Path == "LICENSE" || strings.HasPrefix(a.Path, "docs/") || strings.HasPrefix(a.Path, "licenses/")
		if !public || strings.Contains(lower, "secret") || strings.Contains(lower, "private") || strings.HasSuffix(lower, ".key") || strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".json") {
			return p, errors.New("unexpected or private artifact in fresh offline release")
		}
		if err = verifyBootstrapAsset(ctx, source, a, CoreAsset{}); err != nil {
			return p, errors.New("supplementary signed artifact failed integrity check")
		}
		p.FilesVerified++
	}
	return p, nil
}

// verifiedXrayArchiveMember is called only after the signed frozen compressed
// archive pin is checked; this independently binds the executable bytes to
// installer metadata, not merely the ZIP digest.
func verifiedXrayArchiveMember(ctx context.Context, source update.DirectoryFetcher, a update.Artifact) (string, error) {
	r, e := source.Open(ctx, a)
	if e != nil {
		return "", e
	}
	defer r.Close()
	ra, ok := r.(io.ReaderAt)
	if !ok {
		return "", errors.New("archive random access unavailable")
	}
	z, e := zip.NewReader(ra, a.Size)
	if e != nil {
		return "", e
	}
	var member *zip.File
	for _, f := range z.File {
		if f.Name == "xray" {
			if member != nil {
				return "", errors.New("duplicate Xray executable member")
			}
			member = f
		}
	}
	if member == nil || !member.Mode().IsRegular() || member.UncompressedSize64 == 0 || member.UncompressedSize64 > 128<<20 {
		return "", errors.New("invalid Xray binary member")
	}
	f, e := member.Open()
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, int64(member.UncompressedSize64)+1))
	if e != nil || n != int64(member.UncompressedSize64) || ctx.Err() != nil {
		return "", errors.New("Xray executable member read failed")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
