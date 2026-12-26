package migrate

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

// TestRealOfflineBootstrapBundle is opt-in. The supplied directory contains
// the exact independently acquired pinned release assets and locally built
// executables, not fixture placeholders. This verifies the actual archive
// members, signed manifest, and pins, without staging or installing services.
// Keys are ephemeral test-only values; no production qualification is issued.
func TestRealOfflineBootstrapBundle(t *testing.T) {
	root := os.Getenv("ONYX_REAL_OFFLINE_ASSETS")
	if root == "" {
		t.Skip("optional real offline bootstrap bundle")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatal("absolute clean bundle path required")
	}
	tuic := os.Getenv("ONYX_APPROVED_LAB_TUIC_SHA256")
	if !hashValid(tuic) {
		t.Fatal("independently verified TUIC digest required")
	}
	m := update.Manifest{Format: update.ManifestFormat, Version: "4.0.0-lab", Sequence: 1}
	for _, pin := range BootstrapCoreAssets(tuic) {
		path := filepath.Join(root, filepath.FromSlash(pin.BundlePath))
		st, err := os.Lstat(path)
		if err != nil || !st.Mode().IsRegular() {
			t.Fatalf("missing regular required artifact: %s (%v)", pin.BundlePath, err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil || n != st.Size() {
			t.Fatalf("artifact read: %s", pin.BundlePath)
		}
		a := update.Artifact{Path: pin.BundlePath, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n, Mode: uint32(st.Mode().Perm())}
		if pin.BundlePath == "bin/onyx-panel" {
			a.Service = "onyx-panel"
		}
		m.Files = append(m.Files, a)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := update.Sign(m, key)
	if err != nil {
		t.Fatal(err)
	}
	report, err := VerifyBootstrapBundle(context.Background(), root, signed, pub, tuic, XrayVerifiedBaselineBinarySHA256)
	if err != nil || len(report.Missing) != 0 || report.FilesVerified != len(m.Files) || report.ProductionAllowed {
		t.Fatalf("real bundle validation: %+v %v", report, err)
	}
	xray, err := zip.OpenReader(filepath.Join(root, "assets/Xray-linux-64.zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer xray.Close()
	for _, required := range []string{"xray", "geoip.dat", "geosite.dat"} {
		n := 0
		for _, f := range xray.File {
			if f.Name == required && f.Mode().IsRegular() && f.UncompressedSize64 > 0 {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("expected exact member %s", required)
		}
	}
	t.Logf("actual offline bootstrap: %d files verified, %d independent core pins checked, exact Xray executable verified; production gate closed", report.FilesVerified, report.PinsVerified)
}

// A frozen artifact pin must be a complete hex digest, even when the optional
// real asset set is unavailable on a contributor's workstation.
func TestBootstrapFrozenPinsWellFormed(t *testing.T) {
	for _, a := range BootstrapCoreAssets("246503022bed5a665c77ba3be3450ee400a85aa3503e68077e0c5bce84e1c919") {
		if a.BaselineSHA256 != "" && !hashValid(a.BaselineSHA256) {
			t.Fatalf("invalid SHA-256 pin for %s", a.Name)
		}
		if a.HashAlgorithm == "" {
			continue
		}
		b, err := hex.DecodeString(a.Hash)
		size := 32
		if a.HashAlgorithm == "sha512" {
			size = 64
		}
		if err != nil || len(b) != size {
			t.Fatalf("invalid %s digest for %s", a.HashAlgorithm, a.Name)
		}
	}
}
