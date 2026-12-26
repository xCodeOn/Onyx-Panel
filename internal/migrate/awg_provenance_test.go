package migrate

import (
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
	"testing"
)

func TestFreshAWGCleanArtifactContract(t *testing.T) {
	var found bool
	for _, pin := range BootstrapCoreAssets("") {
		if pin.BundlePath == CleanAWGArtifactPath {
			found = true
			if pin.Hash != CleanAWGSHA256 || pin.BaselineVersion != CleanAWGVersion || pin.TargetPath != "/usr/local/bin/amneziawg-go" || pin.InstallMode != 0755 {
				t.Fatal("incorrect fresh clean AWG pin")
			}
		}
	}
	if !found {
		t.Fatal("missing fresh AWG pin")
	}
	good := update.Artifact{Path: CleanAWGArtifactPath, SHA256: CleanAWGSHA256, Size: CleanAWGSize, Mode: 0755}
	if err := validateCleanSourceArtifact(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*update.Artifact){
		"legacy":         func(a *update.Artifact) { a.SHA256 = HistoricalAWGSHA256 },
		"renamed legacy": func(a *update.Artifact) { a.SHA256 = HistoricalAWGSHA256; a.Path = "docs/old-file.dat" },
		"wrong size":     func(a *update.Artifact) { a.Size-- },
		"wrong mode":     func(a *update.Artifact) { a.Mode = 0644 },
		"service tag":    func(a *update.Artifact) { a.Service = "onyx-panel" },
	} {
		t.Run(name, func(t *testing.T) {
			a := good
			change(&a)
			if validateCleanSourceArtifact(a) == nil {
				t.Fatal("ineligible fresh AWG metadata accepted")
			}
		})
	}
	if ProductionAllowed() {
		t.Fatal("production lock opened")
	}
}

func TestFreshMTProxyAndAWGToolsCleanArtifactContract(t *testing.T) {
	for _, tc := range []struct {
		path, digest, old, target, version string
		size                               int64
	}{
		{CleanMTProxyArtifactPath, CleanMTProxySHA256, HistoricalMTProxySHA256, "/opt/MTProxy/objs/bin/mtproto-proxy", CleanMTProxyVersion, CleanMTProxySize},
		{CleanAWGToolsArtifactPath, CleanAWGToolsSHA256, HistoricalAWGToolsSHA256, "/usr/local/bin/awg", CleanAWGToolsVersion, CleanAWGToolsSize},
		{CleanAWGQuickArtifactPath, CleanAWGQuickSHA256, "", "/usr/local/bin/awg-quick", CleanAWGToolsVersion, CleanAWGQuickSize},
	} {
		t.Run(tc.path, func(t *testing.T) {
			found := false
			for _, pin := range BootstrapCoreAssets("") {
				if pin.BundlePath == tc.path {
					found = true
					if pin.Hash != tc.digest || pin.TargetPath != tc.target || pin.BaselineVersion != tc.version || pin.InstallMode != 0755 {
						t.Fatal("incorrect fresh clean pin")
					}
				}
			}
			if !found {
				t.Fatal("missing fresh clean pin")
			}
			a := update.Artifact{Path: tc.path, SHA256: tc.digest, Size: tc.size, Mode: 0755}
			if err := validateCleanSourceArtifact(a); err != nil {
				t.Fatal(err)
			}
			for name, change := range map[string]func(*update.Artifact){
				"renamed clean": func(a *update.Artifact) { a.Path = "docs/renamed.dat" },
				"wrong size":    func(a *update.Artifact) { a.Size-- },
				"wrong mode":    func(a *update.Artifact) { a.Mode = 0644 },
				"service tag":   func(a *update.Artifact) { a.Service = "onyx-panel" },
				"different digest": func(a *update.Artifact) {
					a.SHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
				},
			} {
				t.Run(name, func(t *testing.T) {
					x := a
					change(&x)
					if validateCleanSourceArtifact(x) == nil {
						t.Fatal("ineligible clean metadata accepted")
					}
				})
			}
			if tc.old != "" {
				x := a
				x.SHA256 = tc.old
				x.Path = "docs/old.dat"
				if validateCleanSourceArtifact(x) == nil {
					t.Fatal("renamed historical binary accepted")
				}
			}
		})
	}
	if validateCleanSourceArtifact(update.Artifact{Path: "docs/incompatible.dat", SHA256: IncompatibleMTProxySHA256}) == nil {
		t.Fatal("incompatible newer-ABI candidate accepted")
	}
	if ProductionAllowed() {
		t.Fatal("production lock opened")
	}
}
