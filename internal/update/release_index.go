package update

// The release index is a nondeploying, signed discovery mechanism. It provides
// no production permission, performs no HTTP requests and never writes a
// checkpoint. Callers must supply independently trusted keys and durable
// trusted installed/highest-seen identities, not values obtained from a server.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	ReleaseIndexFormat   = 1
	maxReleaseIndexBytes = 16 << 10
	releaseIndexDomain   = "onyx-panel:release-index:v1\x00"
	releaseIndexOrigin   = "https://github.com/xCodeOn/Onyx-Panel/releases/download/"
)

var stableVersionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

// IndexBlob identifies a complete published asset. Hashes are lowercase hex.
type IndexBlob struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type ReleaseIdentity struct {
	Version    string `json:"version"`
	Sequence   uint64 `json:"sequence"`
	ManifestID string `json:"manifest_id"`
}

type ReleaseIndex struct {
	Format                 int             `json:"format"`
	Channel                string          `json:"channel"`
	OS                     string          `json:"os"`
	Architecture           string          `json:"architecture"`
	Generation             uint64          `json:"generation"`
	IssuedAt               int64           `json:"issued_at"`
	ExpiresAt              int64           `json:"expires_at"`
	Release                ReleaseIdentity `json:"release"`
	Manifest               IndexBlob       `json:"manifest"`
	ManifestSignature      IndexBlob       `json:"manifest_signature"`
	Qualification          IndexBlob       `json:"qualification"`
	QualificationSignature IndexBlob       `json:"qualification_signature"`
}

// IndexCheckpoint must come from a trusted local store. A zero value is
// permissible only for discovery on a genuinely uninitialized installation.
type IndexCheckpoint struct {
	Installed      ReleaseIdentity
	Seen           ReleaseIdentity
	SeenGeneration uint64
	SeenIndexID    string
}

type SignedReleaseIndex struct {
	Index     []byte
	Signature []byte
}

// VerifiedReleaseIndex cannot be populated from untrusted JSON. It stores a
// copy of scalar values and is usable only after signature/checkpoint checks.
type VerifiedReleaseIndex struct {
	index ReleaseIndex
	id    string
}

type ReleaseIndexAsset struct {
	URL  string
	Blob IndexBlob
}

// IndexCheckpointCandidate returns the verified identity for durable storage;
// it is a proposal, not a stored checkpoint or an installed release.
func (v VerifiedReleaseIndex) IndexCheckpointCandidate() (ReleaseIdentity, uint64, string) {
	return v.index.Release, v.index.Generation, v.id
}

func validIdentity(i ReleaseIdentity) bool {
	return i.Sequence != 0 && stableVersionRE.MatchString(i.Version) && validHash(i.ManifestID)
}

func compareStable(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		av, _ := strconv.Atoi(as[i])
		bv, _ := strconv.Atoi(bs[i])
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

func (b IndexBlob) valid(min, max int64) bool {
	return validHash(b.SHA256) && b.Size >= min && b.Size <= max
}

func (b IndexBlob) Match(raw []byte) bool {
	if int64(len(raw)) != b.Size {
		return false
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) == b.SHA256
}

func (i ReleaseIndex) Validate() error {
	if i.Format != ReleaseIndexFormat || i.Channel != "stable" || i.OS != "linux" || i.Architecture != "amd64" || i.Generation == 0 ||
		!validIdentity(i.Release) || i.Manifest.SHA256 != i.Release.ManifestID ||
		!i.Manifest.valid(1, maxManifestBytes) || !i.ManifestSignature.valid(ed25519.SignatureSize, ed25519.SignatureSize) ||
		!i.Qualification.valid(1, 128<<10) || !i.QualificationSignature.valid(ed25519.SignatureSize, ed25519.SignatureSize) {
		return errors.New("invalid release index metadata")
	}
	// Bound times before subtraction; Unix timestamps are positive and future
	// representable until year 9999.
	if i.IssuedAt <= 0 || i.ExpiresAt > 253402300799 || i.ExpiresAt <= i.IssuedAt || i.ExpiresAt-i.IssuedAt > 7*24*60*60 {
		return errors.New("invalid release index validity window")
	}
	return nil
}

func indexBytes(i ReleaseIndex) ([]byte, error) {
	if err := i.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(i)
}

func indexSignedBytes(raw []byte) []byte {
	return append([]byte(releaseIndexDomain), raw...)
}

// SignReleaseIndex is an offline publishing primitive. It neither generates
// a key nor grants production authorization. The private key stays offline.
func SignReleaseIndex(i ReleaseIndex, key ed25519.PrivateKey) (SignedReleaseIndex, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedReleaseIndex{}, errors.New("invalid index signing key")
	}
	raw, err := indexBytes(i)
	if err != nil {
		return SignedReleaseIndex{}, err
	}
	return SignedReleaseIndex{Index: raw, Signature: ed25519.Sign(key, indexSignedBytes(raw))}, nil
}

// Installed RC/previews were historically represented by the signed native
// manifest. Allow a stable successor while still requiring canonical numeric
// base and a strictly newer sequence; remote index entries are stable only.
func installedStableBase(version string) (string, bool) {
	base, prerelease, hasSuffix := strings.Cut(version, "-")
	if !stableVersionRE.MatchString(base) || (hasSuffix && (prerelease == "" || !versionRE.MatchString(version) || len(version) > 80)) {
		return "", false
	}
	return base, true
}

func checkIndexIdentity(next, previous ReleaseIdentity) error {
	if previous == (ReleaseIdentity{}) {
		return nil
	}
	base, valid := installedStableBase(previous.Version)
	if !valid || previous.Sequence == 0 || !validHash(previous.ManifestID) || next.Sequence < previous.Sequence || compareStable(next.Version, base) < 0 {
		return errors.New("stale release index identity")
	}
	if next.Sequence == previous.Sequence && next != previous {
		return errors.New("conflicting release index sequence")
	}
	// Stable versions identify immutable public tags. No reuse with changed
	// manifest under a higher sequence and same version.
	if next.Version == previous.Version && next != previous {
		return errors.New("conflicting immutable release version")
	}
	return nil
}

func (s SignedReleaseIndex) Verify(key ed25519.PublicKey, now time.Time, checkpoint IndexCheckpoint) (VerifiedReleaseIndex, error) {
	var zero VerifiedReleaseIndex
	if len(s.Index) == 0 || len(s.Index) > maxReleaseIndexBytes || len(s.Signature) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize ||
		!ed25519.Verify(key, indexSignedBytes(s.Index), s.Signature) {
		return zero, errors.New("release index signature verification failed")
	}
	var i ReleaseIndex
	if err := decodeStrict(s.Index, &i); err != nil {
		return zero, errors.New("invalid release index JSON")
	}
	canonical, err := indexBytes(i)
	if err != nil || !bytes.Equal(canonical, s.Index) {
		return zero, errors.New("noncanonical or invalid release index")
	}
	if now.IsZero() || now.Unix() <= 0 || now.Unix() > 253402300799 || i.ExpiresAt <= now.Unix() || i.IssuedAt > now.Unix()+300 {
		return zero, errors.New("release index expired or clock invalid")
	}
	sum := sha256.Sum256(s.Index)
	id := hex.EncodeToString(sum[:])
	if err = checkIndexIdentity(i.Release, checkpoint.Installed); err != nil {
		return zero, err
	}
	if checkpoint.SeenGeneration == 0 {
		if checkpoint.Seen != (ReleaseIdentity{}) || checkpoint.SeenIndexID != "" {
			return zero, errors.New("invalid index checkpoint")
		}
	} else {
		if !validIdentity(checkpoint.Seen) || !validHash(checkpoint.SeenIndexID) ||
			i.Generation < checkpoint.SeenGeneration || (i.Generation == checkpoint.SeenGeneration && (id != checkpoint.SeenIndexID || i.Release != checkpoint.Seen)) {
			return zero, errors.New("replayed or conflicting index generation")
		}
		if err = checkIndexIdentity(i.Release, checkpoint.Seen); err != nil {
			return zero, err
		}
	}
	return VerifiedReleaseIndex{index: i, id: id}, nil
}

// MetadataAssets derives a fixed GitHub origin and immutable numeric tag; it
// never accepts a caller/server URL, query, redirect or custom endpoint.
func (v VerifiedReleaseIndex) MetadataAssets() ([]ReleaseIndexAsset, error) {
	if !validHash(v.id) {
		return nil, errors.New("unverified release index")
	}
	prefix := releaseIndexOrigin + v.index.Release.Version + "/"
	name := "Onyx-Panel-" + v.index.Release.Version + "-linux-amd64-"
	return []ReleaseIndexAsset{
		{prefix + name + "manifest.json", v.index.Manifest},
		{prefix + name + "manifest.sig", v.index.ManifestSignature},
		{prefix + name + "qualification.json", v.index.Qualification},
		{prefix + name + "qualification.sig", v.index.QualificationSignature},
	}, nil
}

// BindManifest verifies both exact index references and existing manifest
// signature/identity. Qualification bytes are checked for identity only: the
// existing independent qualification verifier and production gate still apply.
func (v VerifiedReleaseIndex) BindManifest(s SignedManifest, releaseKey ed25519.PublicKey, qualification, qualificationSig []byte) (Manifest, []ReleaseIndexAsset, error) {
	if !validHash(v.id) || !v.index.Manifest.Match(s.Manifest) || !v.index.ManifestSignature.Match(s.Signature) ||
		!v.index.Qualification.Match(qualification) || !v.index.QualificationSignature.Match(qualificationSig) {
		return Manifest{}, nil, errors.New("release index metadata hash or size mismatch")
	}
	m, id, err := s.Verify(releaseKey)
	if err != nil || (ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id}) != v.index.Release {
		return Manifest{}, nil, errors.New("release index manifest identity mismatch")
	}
	// Flat content-addressed asset names are independent of file paths,
	// percent escaping, and GitHub's slash restrictions. A shared digest and
	// size intentionally share a download; installed path/mode remain in m.
	prefix := releaseIndexOrigin + m.Version + "/"
	assets := make([]ReleaseIndexAsset, 0, len(m.Files))
	seen := map[string]bool{}
	for _, a := range m.Files {
		name := fmt.Sprintf("artifact-%s-%d", a.SHA256, a.Size)
		if !seen[name] {
			assets = append(assets, ReleaseIndexAsset{prefix + name, IndexBlob{a.SHA256, a.Size}})
			seen[name] = true
		}
	}
	return m, assets, nil
}
