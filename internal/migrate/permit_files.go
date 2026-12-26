package migrate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const QualificationReceiptPath = "/etc/onyx-panel/qualification.json"
const QualificationSignaturePath = "/etc/onyx-panel/qualification.sig"

func trustedRootFile(path string, limit int) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || limit <= 0 {
		return nil, errors.New("invalid trusted path")
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		fi, e := os.Lstat(dir)
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return nil, errors.New("unsafe trusted parent")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return nil, errors.New("trusted parent not root-owned")
		}
		if dir == "/" {
			break
		}
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Size() <= 0 || fi.Size() > int64(limit) {
		return nil, errors.New("invalid trusted file")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Nlink != 1 {
		return nil, errors.New("untrusted file owner or hardlink")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil || len(b) > limit || int64(len(b)) != fi.Size() {
		return nil, errors.New("trusted file changed")
	}
	return b, nil
}

// VerifyInstalledReleaseArtifact checks the signature-verified installed
// release and exact artifact bytes against its manifest. It never trusts a
// path supplied through HTTP. The preview gate refuses before any host access.
func VerifyInstalledReleaseArtifact(name string) (string, string, error) {
	if !ProductionAllowed() {
		return "", "", ErrProductionLocked
	}
	if os.Geteuid() != 0 || (name != "bin/onyx-panel" && name != "bin/onyx-updater" && name != "bin/onyx-helper") {
		return "", "", errors.New("unqualified artifact selection")
	}
	pub, e := trustedRootFile(ReleasePublicKeyPath, ed25519.PublicKeySize)
	if e != nil || len(pub) != ed25519.PublicKeySize {
		return "", "", errors.New("release public key unavailable")
	}
	manifest, ok, e := (update.Engine{Root: "/opt/onyx-next", PublicKey: ed25519.PublicKey(pub)}).Current()
	if e != nil || !ok {
		return "", "", errors.New("installed signed release unavailable")
	}
	path := filepath.Join("/opt/onyx-next/current", name)
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil {
		return "", "", e
	}
	rel, e := filepath.Rel("/opt/onyx-next/releases", resolved)
	parts := strings.Split(rel, string(filepath.Separator))
	if e != nil || len(parts) != 3 || len(parts[0]) != 64 || strings.Join(parts[1:], "/") != name {
		return "", "", errors.New("installed release artifact escapes trusted tree")
	}
	b, e := trustedRootFile(resolved, maxBinary)
	if e != nil {
		return "", "", e
	}
	digest := sha256.Sum256(b)
	got := hex.EncodeToString(digest[:])
	for _, f := range manifest.Files {
		if f.Path == name && f.Mode == 0755 && f.Size == int64(len(b)) && f.SHA256 == got {
			return manifest.Version, got, nil
		}
	}
	return "", "", errors.New("installed artifact does not match signed manifest")
}

// LoadRuntimePermit loads only fixed root-owned local qualification material
// after the independent production gate is open. The signed target and binary
// are verified against the installed release, then mint the opaque capability.
func LoadRuntimePermit(target, panelBinary string) (*RuntimePermit, error) {
	if !ProductionAllowed() {
		return nil, ErrProductionLocked
	}
	if panelBinary != NativePanelBinary {
		return nil, errors.New("unexpected qualified panel binary")
	}
	version, digest, e := VerifyInstalledReleaseArtifact("bin/onyx-panel")
	if e != nil {
		return nil, e
	}
	if target != "" && target != version {
		return nil, errors.New("qualified target differs from installed release")
	}
	receipt, e := qualificationFor(version, digest)
	if e != nil {
		return nil, e
	}
	key, e := trustedRootFile(QualificationKeyPath, ed25519.PublicKeySize)
	if e != nil {
		return nil, e
	}
	m, e := receipt.Verify(ed25519.PublicKey(key))
	if e != nil || m.BinarySHA256 != digest || m.Target != version {
		return nil, errors.New("installed binary qualification mismatch")
	}
	resolved, e := filepath.EvalSymlinks(panelBinary)
	if e != nil {
		return nil, e
	}
	bin, e := trustedRootFile(resolved, maxBinary)
	if e != nil {
		return nil, e
	}
	return NewRuntimePermit(RuntimeQualification{Receipt: receipt, TrustedKey: ed25519.PublicKey(key), Source: m.Source, Target: version, Binary: bin})
}

// Version + exact panel digest prevents distinct version receipts sharing a
// binary from aliasing. Both files are published as one immutable directory.
const QualificationArchive = "/etc/onyx-panel/qualifications"

func qualificationID(version, digest string) string {
	h := sha256.Sum256([]byte(version + "\x00" + digest))
	return hex.EncodeToString(h[:])
}
func qualificationFor(version, digest string) (SignedManifest, error) {
	var zero SignedManifest
	if !versionPattern.MatchString(version) || len(version) > 80 || len(digest) != 64 {
		return zero, errors.New("invalid qualification identity")
	}
	scoped := filepath.Join(QualificationArchive, qualificationID(version, digest))
	if _, e := os.Lstat(scoped); errors.Is(e, os.ErrNotExist) {
		// If archive exists, its own metadata must be safe even on the fallback.
		if fi, e := os.Lstat(QualificationArchive); e == nil {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || !ok || st.Uid != 0 {
				return zero, errors.New("invalid qualification archive")
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return zero, e
		}
		raw, e := trustedRootFile(QualificationReceiptPath, 64<<10)
		if e != nil {
			return zero, e
		}
		sig, e := trustedRootFile(QualificationSignaturePath, ed25519.SignatureSize)
		if e != nil {
			return zero, e
		}
		return SignedManifest{raw, sig}, nil
	} else if e != nil {
		return zero, e
	}
	raw, e := trustedRootFile(filepath.Join(scoped, "qualification.json"), 64<<10)
	if e != nil {
		return zero, errors.New("incomplete scoped qualification receipt")
	}
	sig, e := trustedRootFile(filepath.Join(scoped, "qualification.sig"), ed25519.SignatureSize)
	if e != nil {
		return zero, errors.New("incomplete scoped qualification signature")
	}
	return SignedManifest{raw, sig}, nil
}

// VerifyRunningReleaseArtifact binds the running process, not merely the
// current symlink, to the signature-verified artifact. This also reports the
// selected immutable package ID for maintenance admission.
func VerifyRunningReleaseArtifact(name string) (version, digest, releaseID string, err error) {
	version, digest, err = VerifyInstalledReleaseArtifact(name)
	if err != nil {
		return
	}
	f, e := os.Open("/proc/self/exe")
	if e != nil {
		err = errors.New("running executable identity unavailable")
		return
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, maxBinary+1))
	if e != nil || n == 0 || n > maxBinary || hex.EncodeToString(h.Sum(nil)) != digest {
		err = errors.New("running executable digest mismatch")
		return
	}
	current, e := os.Readlink("/opt/onyx-next/current")
	if e != nil || !strings.HasPrefix(current, "releases/") {
		err = errors.New("current immutable release unavailable")
		return
	}
	releaseID = strings.TrimPrefix(current, "releases/")
	id, e := hex.DecodeString(releaseID)
	if e != nil || len(id) != 32 || strings.ToLower(releaseID) != releaseID {
		err = errors.New("current immutable release identity invalid")
		return
	}
	// Recheck after hashing: the selected package must still have the same artifact.
	v, d, e := VerifyInstalledReleaseArtifact(name)
	again, e2 := os.Readlink("/opt/onyx-next/current")
	if e != nil || e2 != nil || v != version || d != digest || again != current {
		err = errors.New("installed release changed while verifying executable")
		return
	}
	return
}
