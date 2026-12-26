package migrate

// Explicit operator acceptance is not independent qualification or production
// permission. This file is pure cryptographic validation; it has no host IO,
// gate changes, runtime capability constructor, installer or key generation.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const (
	ScopeOperatorAccepted       = "operator-accepted"
	OperatorFreshInstall        = "fresh-install"
	OperatorMigratePanel        = "migrate-panel"
	OperatorUpdatePanel         = "update-panel"
	OperatorRunInstalled        = "run-installed"
	operatorAuthorizationDomain = "onyx-panel:operator-acceptance:v1\x00"
	operatorMachineDomain       = "onyx-panel:operator-machine:v1\x00"
	operatorAuthorizationMax    = 16 << 10
)

var operatorMachineIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

type OperatorDeploymentAuthorization struct {
	Format         int                    `json:"format"`
	Scope          string                 `json:"scope"`
	Operation      string                 `json:"operation"`
	MachineBinding string                 `json:"machine_binding"`
	Source         update.ReleaseIdentity `json:"source"`
	Target         update.ReleaseIdentity `json:"target"`
	PanelSHA256    string                 `json:"panel_sha256"`
	UpdaterSHA256  string                 `json:"updater_sha256"`
	IssuedAt       int64                  `json:"issued_at"`
	ExpiresAt      int64                  `json:"expires_at"`
}

type SignedOperatorDeploymentAuthorization struct {
	Authorization []byte
	Signature     []byte
}

// Trusted inputs must come from the independently authenticated operator,
// installed release, local machine identity and release/qualification trust.
// They are not read from the signed authorization or package itself.
type OperatorDeploymentContext struct {
	Operation        string
	MachineBinding   string
	Source           update.ReleaseIdentity
	Release          update.SignedManifest
	OperatorKey      ed25519.PublicKey
	ReleaseKey       ed25519.PublicKey
	QualificationKey ed25519.PublicKey
	Now              time.Time
}

// VerifiedOperatorDeploymentAuthorization deliberately cannot mint a
// RuntimePermit or be populated by JSON decoding. A successful verification
// proves only exact explicit operator consent, not any Passed category.
type VerifiedOperatorDeploymentAuthorization struct {
	authorization  OperatorDeploymentAuthorization
	digest         string
	hostProvenance operatorHostProvenance
}

func (v VerifiedOperatorDeploymentAuthorization) Identity() (OperatorDeploymentAuthorization, string, bool) {
	return v.authorization, v.digest, operatorHash(v.digest)
}

func operatorHash(h string) bool {
	if len(h) != sha256.Size*2 || h != strings.ToLower(h) {
		return false
	}
	_, e := hex.DecodeString(h)
	return e == nil
}

func operatorVersion(v string) bool { return len(v) <= 80 && versionPattern.MatchString(v) }

func operatorReleaseIdentity(i update.ReleaseIdentity) bool {
	return i.Sequence != 0 && operatorVersion(i.Version) && operatorHash(i.ManifestID)
}

// ComputeOperatorMachineBinding uses a canonical current machine ID and
// independent random 32-byte local nonce. The nonce is expected to be
// provisioned persistently by the operator's separate host setup; neither
// raw machine ID nor nonce is included in an authorization. This primitive
// does not read or create either input, and is not hardware attestation.
func ComputeOperatorMachineBinding(machineID string, nonce []byte) (string, error) {
	if !operatorMachineIDPattern.MatchString(machineID) || machineID == strings.Repeat("0", 32) || len(nonce) != 32 || bytes.Equal(nonce, make([]byte, 32)) {
		return "", errors.New("invalid local operator machine binding input")
	}
	h := sha256.New()
	h.Write([]byte(operatorMachineDomain))
	h.Write([]byte(machineID))
	h.Write(nonce)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func validateOperatorAuthorization(a OperatorDeploymentAuthorization) error {
	if a.Format != 1 || a.Scope != ScopeOperatorAccepted || !operatorHash(a.MachineBinding) || !operatorReleaseIdentity(a.Target) || !operatorHash(a.PanelSHA256) || !operatorHash(a.UpdaterSHA256) ||
		a.IssuedAt <= 0 || a.IssuedAt > 253402300799 {
		return errors.New("invalid operator authorization identity")
	}
	switch a.Operation {
	case OperatorFreshInstall:
		if a.Source != (update.ReleaseIdentity{Version: SourceFresh}) {
			return errors.New("invalid fresh operator source")
		}
	case OperatorMigratePanel:
		if a.Source != (update.ReleaseIdentity{Version: LegacyVersion}) || a.Target.Version == LegacyVersion {
			return errors.New("invalid migration operator source")
		}
	case OperatorUpdatePanel:
		if !operatorReleaseIdentity(a.Source) || a.Target.Sequence <= a.Source.Sequence || a.Target.Version == a.Source.Version {
			return errors.New("invalid update operator source")
		}
	case OperatorRunInstalled:
		if a.Source != a.Target || a.ExpiresAt != 0 {
			return errors.New("invalid installed operator authorization")
		}
		return nil
	default:
		return errors.New("unknown operator operation")
	}
	// Activation intent is always time-limited, unlike a separate exact
	// installed-run authorization. No wildcard, lifetime install or recovery
	// authority is granted by this primitive.
	if a.ExpiresAt <= a.IssuedAt || a.ExpiresAt > 253402300799 || a.ExpiresAt-a.IssuedAt > 24*60*60 {
		return errors.New("invalid operator activation validity")
	}
	return nil
}

func operatorAuthorizationBytes(a OperatorDeploymentAuthorization) ([]byte, error) {
	if e := validateOperatorAuthorization(a); e != nil {
		return nil, e
	}
	return json.Marshal(a)
}

func operatorSignedBytes(raw []byte) []byte {
	return append([]byte(operatorAuthorizationDomain), raw...)
}

// SignOperatorDeploymentAuthorization is an offline signing primitive. It
// does not generate keys, verify release artifacts, authorize installation or
// represent any independently passed qualification.
func SignOperatorDeploymentAuthorization(a OperatorDeploymentAuthorization, key ed25519.PrivateKey) (SignedOperatorDeploymentAuthorization, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedOperatorDeploymentAuthorization{}, errors.New("invalid operator signing key")
	}
	raw, e := operatorAuthorizationBytes(a)
	if e != nil {
		return SignedOperatorDeploymentAuthorization{}, e
	}
	return SignedOperatorDeploymentAuthorization{raw, ed25519.Sign(key, operatorSignedBytes(raw))}, nil
}

func (s SignedOperatorDeploymentAuthorization) Verify(c OperatorDeploymentContext) (VerifiedOperatorDeploymentAuthorization, error) {
	var zero VerifiedOperatorDeploymentAuthorization
	if len(c.OperatorKey) != ed25519.PublicKeySize || len(c.ReleaseKey) != ed25519.PublicKeySize || len(c.QualificationKey) != ed25519.PublicKeySize ||
		bytes.Equal(c.OperatorKey, c.ReleaseKey) || bytes.Equal(c.OperatorKey, c.QualificationKey) || bytes.Equal(c.ReleaseKey, c.QualificationKey) {
		return zero, errors.New("distinct independently trusted operator, release and qualification keys required")
	}
	if len(s.Authorization) == 0 || len(s.Authorization) > operatorAuthorizationMax || len(s.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(c.OperatorKey, operatorSignedBytes(s.Authorization), s.Signature) {
		return zero, errors.New("operator authorization signature invalid")
	}
	var a OperatorDeploymentAuthorization
	d := json.NewDecoder(bytes.NewReader(s.Authorization))
	d.DisallowUnknownFields()
	if e := d.Decode(&a); e != nil {
		return zero, errors.New("invalid operator authorization JSON")
	}
	if _, e := d.Token(); e != io.EOF {
		return zero, errors.New("trailing operator authorization JSON")
	}
	raw, e := operatorAuthorizationBytes(a)
	if e != nil || !bytes.Equal(raw, s.Authorization) {
		return zero, errors.New("invalid or noncanonical operator authorization")
	}
	if c.Now.IsZero() || c.Now.Unix() <= 0 || c.Now.Unix() > 253402300799 || a.IssuedAt > c.Now.Unix()+300 || (a.ExpiresAt != 0 && a.ExpiresAt <= c.Now.Unix()) {
		return zero, errors.New("operator authorization expired or clock invalid")
	}
	if !operatorHash(c.MachineBinding) || a.MachineBinding != c.MachineBinding || a.Operation != c.Operation || a.Source != c.Source {
		return zero, errors.New("operator authorization machine, operation or source mismatch")
	}
	manifest, id, e := c.Release.Verify(c.ReleaseKey)
	if e != nil || a.Target != (update.ReleaseIdentity{Version: manifest.Version, Sequence: manifest.Sequence, ManifestID: id}) {
		return zero, errors.New("operator authorization exact release mismatch")
	}
	foundPanel, foundUpdater := false, false
	for _, f := range manifest.Files {
		switch f.Path {
		case "bin/onyx-panel":
			foundPanel = f.Mode == 0755 && f.Size > 0 && f.SHA256 == a.PanelSHA256
		case "bin/onyx-updater":
			foundUpdater = f.Mode == 0755 && f.Size > 0 && f.SHA256 == a.UpdaterSHA256
		}
	}
	if !foundPanel || !foundUpdater {
		return zero, errors.New("operator authorization panel or updater digest mismatch")
	}
	sum := sha256.Sum256(s.Authorization)
	return VerifiedOperatorDeploymentAuthorization{authorization: a, digest: hex.EncodeToString(sum[:])}, nil
}
