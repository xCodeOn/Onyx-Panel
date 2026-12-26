package migrate

import (
	"errors"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

// Clean, independently reproduced official source builds. These are new
// fresh-install contracts only, not maintenance actions on existing services.
// Legacy discovery compatibility markers and panel-only upgrades stay intact.
const (
	CleanAWGArtifactPath = "assets/amneziawg-go-linux-amd64"
	CleanAWGVersion      = "v3.1.20260828"
	CleanAWGSHA256       = "5e68f613e2ab9fb68fcad3cf10d6f08b59c9a50168a2f0dab9380a24c0040853"
	CleanAWGSize         = 5157743
	HistoricalAWGSHA256  = "9b8912d203ba7142c1957913047bb9efd6e02c173c1f3bf852c652b16aada60f"

	CleanMTProxyArtifactPath = "assets/mtproto-proxy-linux-amd64"
	CleanMTProxyVersion      = "f36d8af769ffaeac36978d38c2c0f6d1104c2137"
	CleanMTProxySHA256       = "04a373298eb3d3a0c292f5404b06cea6afe09c539a2da42e652102e7e01e1c7f"
	CleanMTProxySize         = 518656
	HistoricalMTProxySHA256  = "fe65da66fefc2501f7d7958044b222b313da25e7a025aa0df6a5236d14fa893a"
	// The independently-built newer-ABI experiment is also not allowed.
	IncompatibleMTProxySHA256 = "3dbe8532ea7530157ac0183abc33b9487f98450a06e92b27601b1165e01a3863"

	CleanAWGToolsArtifactPath = "assets/awg-linux-amd64"
	CleanAWGQuickArtifactPath = "assets/awg-quick-linux-amd64"
	CleanAWGToolsVersion      = "v3.1.20260812"
	CleanAWGToolsSHA256       = "a6b435063770c66fb7c70466933d0cf6cebabe9ef637901196ac7a1399a1d476"
	CleanAWGToolsSize         = 137688
	HistoricalAWGToolsSHA256  = "23d29323258166183eeeb288c1f9f08b879f3707e54591b1bfb2402413f6d8d8"
	// Exact unchanged upstream wg-quick script.
	CleanAWGQuickSHA256 = "f4bb0f5d63665ade87f0cb9f2185c43515cff09868637eb311f98f65a318722c"
	CleanAWGQuickSize   = 13492
)

func cleanSourceArtifactMetadata(path string) (string, int64, bool) {
	switch path {
	case CleanAWGArtifactPath:
		return CleanAWGSHA256, CleanAWGSize, true
	case CleanMTProxyArtifactPath:
		return CleanMTProxySHA256, CleanMTProxySize, true
	case CleanAWGToolsArtifactPath:
		return CleanAWGToolsSHA256, CleanAWGToolsSize, true
	case CleanAWGQuickArtifactPath:
		return CleanAWGQuickSHA256, CleanAWGQuickSize, true
	}
	return "", 0, false
}

func validateCleanSourceArtifact(a update.Artifact) error {
	switch a.SHA256 {
	case HistoricalAWGSHA256, HistoricalMTProxySHA256, HistoricalAWGToolsSHA256, IncompatibleMTProxySHA256:
		return errors.New("historical dirty or incompatible build prohibited in new fresh bundle")
	case CleanAWGSHA256:
		if a.Path != CleanAWGArtifactPath {
			return errors.New("clean AmneziaWG artifact at wrong path")
		}
	case CleanMTProxySHA256:
		if a.Path != CleanMTProxyArtifactPath {
			return errors.New("clean MTProxy artifact at wrong path")
		}
	case CleanAWGToolsSHA256:
		if a.Path != CleanAWGToolsArtifactPath {
			return errors.New("clean AWG tools artifact at wrong path")
		}
	case CleanAWGQuickSHA256:
		if a.Path != CleanAWGQuickArtifactPath {
			return errors.New("clean AWG quick artifact at wrong path")
		}
	}
	if digest, size, ok := cleanSourceArtifactMetadata(a.Path); ok && (a.SHA256 != digest || a.Size != size || a.Mode != 0755 || a.Service != "") {
		return errors.New("new fresh bundle requires exact clean source-built artifact")
	}
	return nil
}
