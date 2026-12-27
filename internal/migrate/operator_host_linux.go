package migrate

// Host-local operator acceptance preparation for one manual 3.1.5 panel
// migration. This does not install, start services, mint RuntimePermit or
// alter ProductionAllowed. The operator's local root account is the trust
// boundary; signed release/qualification keys must already be independently
// trusted. No operator private signing key is retained or exported.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
	"golang.org/x/sys/unix"
)

const LocalOperatorAcceptancePath = "/etc/onyx-panel/operator-acceptance"
const localOperatorDir = "operator-acceptance"
const operatorConsumedFile = "migration-consumed.json"

type LocalOperatorAcceptance struct {
	ReleaseID               string `json:"release_id"`
	Version                 string `json:"version"`
	MachineBinding          string `json:"machine_binding"`
	OperatorPublicKeySHA256 string `json:"operator_public_key_sha256"`
}

type localOperatorConsumed struct {
	Format          int    `json:"format"`
	MigrationDigest string `json:"migration_digest"`
	RunDigest       string `json:"run_digest"`
	ConsumedAt      int64  `json:"consumed_at"`
}

func operatorHostRoot(root string) (*os.File, error) {
	if root != "/" {
		return openDirectStageRoot(root)
	}
	if !operatorTrialBuild || os.Geteuid() != 0 {
		return nil, ErrProductionLocked
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), "operator host root"), nil
}

func operatorHostDir(parent *os.File, name string, private bool) (*os.File, error) {
	if !safeDirectPart(name) {
		return nil, errors.New("invalid local operator path")
	}
	fd, e := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, errors.New("unsafe operator directory")
	}
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 || (private && st.Mode&07777 != 0700) {
		unix.Close(fd)
		return nil, errors.New("untrusted operator directory")
	}
	return os.NewFile(uintptr(fd), "operator directory"), nil
}

func operatorHostRead(dir *os.File, name string, limit int, private bool) ([]byte, error) {
	if !safeDirectPart(name) || limit <= 0 {
		return nil, errors.New("invalid operator file")
	}
	fd, e := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, errors.New("operator file unavailable")
	}
	f := os.NewFile(uintptr(fd), "private operator file")
	defer f.Close()
	var before, after, named unix.Stat_t
	same := func(a, b unix.Stat_t) bool {
		return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
	}
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07022 != 0 || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 || (private && before.Mode&07777 != 0600) || before.Size <= 0 || before.Size > int64(limit) {
		return nil, errors.New("unsafe operator file")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil || int64(len(b)) != before.Size || unix.Fstat(fd, &after) != nil || unix.Fstatat(int(dir.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !same(before, after) || !same(after, named) {
		return nil, errors.New("operator file changed")
	}
	return b, nil
}

func operatorHostWrite(dir *os.File, name string, data []byte) error {
	if !safeDirectPart(name) || len(data) == 0 {
		return errors.New("invalid operator output")
	}
	fd, e := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return errors.New("operator output exists or unavailable")
	}
	f := os.NewFile(uintptr(fd), "operator output")
	defer f.Close()
	// Keep an incomplete O_EXCL consumption marker on failure. A later
	// attempt must fail closed rather than silently authorize a second run.
	if n, e := f.Write(data); e != nil || n != len(data) {
		return errors.New("operator output write failed")
	}
	if e = f.Sync(); e != nil {
		return e
	}
	var st, named unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&07777 != 0600 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size != int64(len(data)) ||
		unix.Fstatat(int(dir.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Dev != named.Dev || st.Ino != named.Ino || st.Ctim != named.Ctim || st.Mtim != named.Mtim {
		return errors.New("operator output changed")
	}
	return dir.Sync()
}

func operatorHostDirs(root string) (host, etc, panel *os.File, err error) {
	host, err = operatorHostRoot(root)
	if err != nil {
		return
	}
	etc, err = operatorHostDir(host, "etc", false)
	if err != nil {
		host.Close()
		return
	}
	panel, err = operatorHostDir(etc, "onyx-panel", false)
	if err != nil {
		etc.Close()
		host.Close()
	}
	return
}

func readOperatorMachineID(etc *os.File) (string, error) {
	b, e := operatorHostRead(etc, "machine-id", 33, false)
	if e != nil {
		return "", e
	}
	id := strings.TrimSuffix(string(b), "\n")
	if !operatorMachineIDPattern.MatchString(id) || id == strings.Repeat("0", 32) {
		return "", errors.New("invalid local machine identity")
	}
	return id, nil
}

func requireOperatorLegacy(panel *os.File) error {
	raw, e := operatorHostRead(panel, "version", 32, false)
	if e != nil || strings.TrimSuffix(string(raw), "\n") != LegacyVersion {
		return errors.New("exact legacy 3.1.5 operator migration required")
	}
	return nil
}

func migrationAcceptanceTarget(release update.SignedManifest, key ed25519.PublicKey) (update.ReleaseIdentity, string, string, error) {
	m, id, e := release.Verify(key)
	if e != nil {
		return update.ReleaseIdentity{}, "", "", e
	}
	target := update.ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id}
	if !operatorReleaseIdentity(target) || target.Version == LegacyVersion {
		return target, "", "", errors.New("invalid operator migration target")
	}
	panel, updater := "", ""
	for _, a := range m.Files {
		if a.Mode != 0755 || a.Size <= 0 {
			continue
		}
		switch a.Path {
		case "bin/onyx-panel":
			panel = a.SHA256
		case "bin/onyx-updater":
			updater = a.SHA256
		}
	}
	if !operatorHash(panel) || !operatorHash(updater) {
		return target, "", "", errors.New("signed release lacks exact panel/updater")
	}
	return target, panel, updater, nil
}

// operatorAcceptanceStore is an owner-only container of immutable
// release-specific authorizations. Old exact run receipts remain available
// for rollback; this manual migration helper cannot prepare updates.
func operatorAcceptanceStore(panel *os.File, create bool) (*os.File, error) {
	if create {
		if e := unix.Mkdirat(int(panel.Fd()), localOperatorDir, 0700); e == nil {
			if e = panel.Sync(); e != nil {
				return nil, e
			}
		} else if !errors.Is(e, unix.EEXIST) {
			return nil, e
		}
	}
	return operatorHostDir(panel, localOperatorDir, true)
}

func openOperatorAcceptance(panel *os.File, release update.SignedManifest, key ed25519.PublicKey) (*os.File, error) {
	_, id, e := release.Verify(key)
	if e != nil || !operatorHash(id) {
		return nil, errors.New("invalid acceptance release")
	}
	store, e := operatorAcceptanceStore(panel, false)
	if e != nil {
		return nil, e
	}
	defer store.Close()
	return operatorHostDir(store, id, true)
}

// OperatorMigrationAcknowledgment is a release-specific, explicit acceptance
// phrase, not a qualification or a default flag. Display it to the human
// operator before requesting acknowledgment. No host files are touched.
func OperatorMigrationAcknowledgment(release update.SignedManifest, releaseKey ed25519.PublicKey) (string, error) {
	target, _, _, e := migrationAcceptanceTarget(release, releaseKey)
	if e != nil {
		return "", e
	}
	return "ACCEPT UNQUALIFIED MIGRATION " + LegacyVersion + " -> " + target.Version + " SHA256 " + target.ManifestID, nil
}

func operatorKeysOK(releaseKey, qualificationKey ed25519.PublicKey) bool {
	return len(releaseKey) == ed25519.PublicKeySize && len(qualificationKey) == ed25519.PublicKeySize && !bytes.Equal(releaseKey, qualificationKey)
}

// PrepareLocalOperatorMigrationAcceptance atomically writes a new exact
// local acceptance directory. It only permits first-time manual migration
// preparation, not update/fresh-install, and refuses any existing acceptance.
// Real root is allowed only as root; tests use owned private /tmp directories.
func PrepareLocalOperatorMigrationAcceptance(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, ack string, now time.Time) (LocalOperatorAcceptance, error) {
	var zero LocalOperatorAcceptance
	if !operatorKeysOK(releaseKey, qualificationKey) || now.IsZero() || now.Unix() <= 0 || now.Unix() > 253402300799-3600 {
		return zero, errors.New("invalid operator preparation trust or time")
	}
	want, e := OperatorMigrationAcknowledgment(release, releaseKey)
	if e != nil || ack != want {
		return zero, errors.New("explicit exact operator migration acknowledgment required")
	}
	target, panelHash, updaterHash, e := migrationAcceptanceTarget(release, releaseKey)
	if e != nil {
		return zero, e
	}
	host, etc, panel, e := operatorHostDirs(root)
	if e != nil {
		return zero, e
	}
	defer host.Close()
	defer etc.Close()
	defer panel.Close()
	if e = requireOperatorLegacy(panel); e != nil {
		return zero, e
	}
	machineID, e := readOperatorMachineID(etc)
	if e != nil {
		return zero, e
	}
	store, e := operatorAcceptanceStore(panel, true)
	if e != nil {
		return zero, e
	}
	defer store.Close()
	nonce := make([]byte, 32)
	if _, e = rand.Read(nonce); e != nil {
		return zero, e
	}
	defer clear(nonce)
	binding, e := ComputeOperatorMachineBinding(machineID, nonce)
	if e != nil {
		return zero, e
	}
	return writeLocalOperatorAcceptance(store, release, releaseKey, qualificationKey, nonce, binding, OperatorMigratePanel, update.ReleaseIdentity{Version: LegacyVersion}, target, panelHash, updaterHash, now, 3600)
}

func writeLocalOperatorAcceptance(store *os.File, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, nonce []byte, binding, operation string, source, target update.ReleaseIdentity, panelHash, updaterHash string, now time.Time, validity int64) (LocalOperatorAcceptance, error) {
	var zero LocalOperatorAcceptance
	var existing unix.Stat_t
	if e := unix.Fstatat(int(store.Fd()), target.ManifestID, &existing, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
		return zero, errors.New("operator acceptance already exists or unavailable")
	}
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return zero, e
	}
	defer clear(priv)
	if bytes.Equal(pub, releaseKey) || bytes.Equal(pub, qualificationKey) {
		return zero, errors.New("operator signing key collision")
	}
	a := OperatorDeploymentAuthorization{Format: 1, Scope: ScopeOperatorAccepted, Operation: operation, MachineBinding: binding,
		Source: source, Target: target, PanelSHA256: panelHash, UpdaterSHA256: updaterHash, IssuedAt: now.Unix(), ExpiresAt: now.Unix() + validity}
	migration, e := SignOperatorDeploymentAuthorization(a, priv)
	if e != nil {
		return zero, e
	}
	run := a
	run.Operation = OperatorRunInstalled
	run.Source = target
	run.ExpiresAt = 0
	runtime, e := SignOperatorDeploymentAuthorization(run, priv)
	if e != nil {
		return zero, e
	}
	c := OperatorDeploymentContext{Operation: a.Operation, MachineBinding: binding, Source: a.Source, Release: release, OperatorKey: pub, ReleaseKey: releaseKey, QualificationKey: qualificationKey, Now: now}
	if _, e = migration.Verify(c); e != nil {
		return zero, e
	}
	c.Operation, c.Source = run.Operation, run.Source
	if _, e = runtime.Verify(c); e != nil {
		return zero, e
	}
	var token [16]byte
	if _, e = rand.Read(token[:]); e != nil {
		return zero, e
	}
	name := ".operator-" + hex.EncodeToString(token[:])
	if e = unix.Mkdirat(int(store.Fd()), name, 0700); e != nil {
		return zero, e
	}
	d, e := operatorHostDir(store, name, true)
	if e != nil {
		_ = unix.Unlinkat(int(store.Fd()), name, unix.AT_REMOVEDIR)
		return zero, e
	}
	defer d.Close()
	files := []struct {
		name string
		data []byte
	}{
		{"operator.pub", pub}, {"machine-nonce", nonce}, {"release.pub", releaseKey}, {"qualification.pub", qualificationKey},
		{"manifest.json", release.Manifest}, {"manifest.sig", release.Signature}, {"migration.json", migration.Authorization}, {"migration.sig", migration.Signature}, {"run.json", runtime.Authorization}, {"run.sig", runtime.Signature},
	}
	published := false
	defer func() {
		if !published {
			for _, x := range files {
				_ = unix.Unlinkat(int(d.Fd()), x.name, 0)
			}
			_ = unix.Unlinkat(int(store.Fd()), name, unix.AT_REMOVEDIR)
		}
	}()
	for _, x := range files {
		if e = operatorHostWrite(d, x.name, x.data); e != nil {
			return zero, e
		}
	}
	if e = d.Sync(); e != nil {
		return zero, e
	}
	if e = unix.Renameat2(int(store.Fd()), name, int(store.Fd()), target.ManifestID, unix.RENAME_NOREPLACE); e != nil {
		return zero, errors.New("operator acceptance publication refused")
	}
	published = true
	if e = store.Sync(); e != nil {
		return zero, e
	}
	return LocalOperatorAcceptance{target.ManifestID, target.Version, binding, hash(pub)}, nil
}

type operatorHostMaterial struct {
	migration, run SignedOperatorDeploymentAuthorization
	context        OperatorDeploymentContext
}

func loadLocalOperatorMaterial(etc, d *os.File, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, now time.Time) (operatorHostMaterial, error) {
	var out operatorHostMaterial
	if !operatorKeysOK(releaseKey, qualificationKey) {
		return out, errors.New("distinct release/qualification trust required")
	}
	read := func(name string, max int) ([]byte, error) { return operatorHostRead(d, name, max, true) }
	pub, e := read("operator.pub", 32)
	if e != nil || len(pub) != 32 {
		return out, errors.New("operator public key unavailable")
	}
	nonce, e := read("machine-nonce", 32)
	if e != nil || len(nonce) != 32 {
		return out, errors.New("operator machine nonce unavailable")
	}
	defer clear(nonce)
	machineID, e := readOperatorMachineID(etc)
	if e != nil {
		return out, e
	}
	binding, e := ComputeOperatorMachineBinding(machineID, nonce)
	if e != nil {
		return out, e
	}
	for _, x := range []struct {
		name string
		data []byte
	}{
		{"release.pub", releaseKey}, {"qualification.pub", qualificationKey}, {"manifest.json", release.Manifest}, {"manifest.sig", release.Signature},
	} {
		got, e := read(x.name, len(x.data))
		if e != nil || !bytes.Equal(got, x.data) {
			return out, errors.New("operator trust or exact release changed")
		}
	}
	mr, e := read("migration.json", operatorAuthorizationMax)
	if e != nil {
		return out, e
	}
	ms, e := read("migration.sig", 64)
	if e != nil {
		return out, e
	}
	rr, e := read("run.json", operatorAuthorizationMax)
	if e != nil {
		return out, e
	}
	rs, e := read("run.sig", 64)
	if e != nil {
		return out, e
	}
	out.migration = SignedOperatorDeploymentAuthorization{mr, ms}
	out.run = SignedOperatorDeploymentAuthorization{rr, rs}
	out.context = OperatorDeploymentContext{MachineBinding: binding, Release: release, OperatorKey: ed25519.PublicKey(pub), ReleaseKey: releaseKey, QualificationKey: qualificationKey, Now: now}
	return out, nil
}

func verifyOperatorMaterial(mat operatorHostMaterial, operation string, source update.ReleaseIdentity, activationTime, runTime time.Time) (VerifiedOperatorDeploymentAuthorization, VerifiedOperatorDeploymentAuthorization, error) {
	var zero VerifiedOperatorDeploymentAuthorization
	c := mat.context
	c.Operation = operation
	c.Source = source
	c.Now = activationTime
	migration, e := mat.migration.Verify(c)
	if e != nil {
		return zero, zero, e
	}
	a, _, _ := migration.Identity()
	c.Operation, c.Source, c.Now = OperatorRunInstalled, a.Target, runTime
	run, e := mat.run.Verify(c)
	if e != nil {
		return zero, zero, e
	}
	r, _, _ := run.Identity()
	if r.IssuedAt != a.IssuedAt {
		return zero, zero, errors.New("operator migration/run receipts differ")
	}
	return migration, run, nil
}

// VerifyLocalOperatorMigrationAcceptance is a read-only check for the
// explicitly staged legacy UI bridge. It never writes a consumed marker,
// grants host provenance or creates a runtime permit. Consumption repeats
// these checks and exclusively publishes the marker before any migration.
func VerifyLocalOperatorMigrationAcceptance(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, now time.Time) (VerifiedOperatorDeploymentAuthorization, error) {
	var zero VerifiedOperatorDeploymentAuthorization
	host, etc, panel, e := operatorHostDirs(root)
	if e != nil {
		return zero, e
	}
	defer host.Close()
	defer etc.Close()
	defer panel.Close()
	if e = requireOperatorLegacy(panel); e != nil {
		return zero, e
	}
	d, e := openOperatorAcceptance(panel, release, releaseKey)
	if e != nil {
		return zero, e
	}
	defer d.Close()
	var st unix.Stat_t
	if e = unix.Fstatat(int(d.Fd()), operatorConsumedFile, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
		return zero, errors.New("operator migration acceptance already consumed")
	}
	mat, e := loadLocalOperatorMaterial(etc, d, release, releaseKey, qualificationKey, now)
	if e != nil {
		return zero, e
	}
	migration, _, e := verifyOperatorMaterial(mat, OperatorMigratePanel, update.ReleaseIdentity{Version: LegacyVersion}, now, now)
	if e != nil {
		return zero, e
	}
	if e = unix.Fstatat(int(d.Fd()), operatorConsumedFile, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
		return zero, errors.New("operator migration acceptance already consumed")
	}
	return migration, nil
}

// ConsumeLocalOperatorMigrationAcceptance admits exactly one explicit initial
// migration preparation. It creates a durable exclusive consumed marker
// before returning. No actual migration occurs; a crash/incomplete marker
// blocks retry (future journal-bound recovery is a separate operation).
func ConsumeLocalOperatorMigrationAcceptance(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, now time.Time) (VerifiedOperatorDeploymentAuthorization, error) {
	var zero VerifiedOperatorDeploymentAuthorization
	host, etc, panel, e := operatorHostDirs(root)
	if e != nil {
		return zero, e
	}
	defer host.Close()
	defer etc.Close()
	defer panel.Close()
	if e = requireOperatorLegacy(panel); e != nil {
		return zero, e
	}
	d, e := openOperatorAcceptance(panel, release, releaseKey)
	if e != nil {
		return zero, e
	}
	defer d.Close()
	var st unix.Stat_t
	if e = unix.Fstatat(int(d.Fd()), operatorConsumedFile, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
		return zero, errors.New("operator migration acceptance already consumed")
	}
	mat, e := loadLocalOperatorMaterial(etc, d, release, releaseKey, qualificationKey, now)
	if e != nil {
		return zero, e
	}
	migration, run, e := verifyOperatorMaterial(mat, OperatorMigratePanel, update.ReleaseIdentity{Version: LegacyVersion}, now, now)
	if e != nil {
		return zero, e
	}
	_, md, _ := migration.Identity()
	_, rd, _ := run.Identity()
	raw, e := json.Marshal(localOperatorConsumed{1, md, rd, now.Unix()})
	if e != nil {
		return zero, e
	}
	if e = operatorHostWrite(d, operatorConsumedFile, raw); e != nil {
		return zero, e
	}
	if root == "/" {
		migration.hostProvenance = operatorHostMigrationConsumed
	}
	return migration, nil
}

// VerifyLocalOperatorRunAcceptance only validates the separate durable local
// authorization and its consumed activation binding. The caller must
// independently prove the signed current installed tree and running binary;
// this function does not mint a live runtime permit or bypass any gate.
func verifyLocalOperatorConsumed(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, now time.Time) (VerifiedOperatorDeploymentAuthorization, VerifiedOperatorDeploymentAuthorization, error) {
	var zero VerifiedOperatorDeploymentAuthorization
	host, etc, panel, e := operatorHostDirs(root)
	if e != nil {
		return zero, zero, e
	}
	defer host.Close()
	defer etc.Close()
	defer panel.Close()
	d, e := openOperatorAcceptance(panel, release, releaseKey)
	if e != nil {
		return zero, zero, e
	}
	defer d.Close()
	raw, e := operatorHostRead(d, operatorConsumedFile, 1024, true)
	if e != nil {
		return zero, zero, e
	}
	var consumed localOperatorConsumed
	if json.Unmarshal(raw, &consumed) != nil {
		return zero, zero, errors.New("invalid consumed operator acceptance")
	}
	canonical, e := json.Marshal(consumed)
	if e != nil || !bytes.Equal(canonical, raw) || consumed.Format != 1 || consumed.ConsumedAt <= 0 || now.IsZero() || consumed.ConsumedAt > now.Unix()+300 {
		return zero, zero, errors.New("invalid consumed operator acceptance")
	}
	mat, e := loadLocalOperatorMaterial(etc, d, release, releaseKey, qualificationKey, now)
	if e != nil {
		return zero, zero, e
	}
	var activation OperatorDeploymentAuthorization
	if e = json.Unmarshal(mat.migration.Authorization, &activation); e != nil || (activation.Operation != OperatorMigratePanel && activation.Operation != OperatorUpdatePanel) {
		return zero, zero, errors.New("unknown consumed operator activation")
	}
	migration, run, e := verifyOperatorMaterial(mat, activation.Operation, activation.Source, time.Unix(consumed.ConsumedAt, 0), now)
	if e != nil {
		return zero, zero, e
	}
	_, md, _ := migration.Identity()
	_, rd, _ := run.Identity()
	if consumed.MigrationDigest != md || consumed.RunDigest != rd {
		return zero, zero, errors.New("operator consumed receipt binding mismatch")
	}
	return migration, run, nil
}

func VerifyLocalOperatorRunAcceptance(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, now time.Time) (VerifiedOperatorDeploymentAuthorization, error) {
	_, run, e := verifyLocalOperatorConsumed(root, release, releaseKey, qualificationKey, now)
	// A read-only receipt check does not prove which executable is running.
	// Only the installed runtime loader may add process authority provenance.
	return run, e
}

// VerifyLocalOperatorConsumedMigration preserves the exact consumed
// activation receipt for a verified pending journal, including after
// expiry. The trial permit constructor additionally verifies that journal;
// this helper alone cannot authorize recovery.
func VerifyLocalOperatorConsumedMigration(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, now time.Time) (VerifiedOperatorDeploymentAuthorization, error) {
	migration, _, e := verifyLocalOperatorConsumed(root, release, releaseKey, qualificationKey, now)
	if e == nil {
		a, _, ok := migration.Identity()
		if !ok || a.Operation != OperatorMigratePanel {
			return VerifiedOperatorDeploymentAuthorization{}, errors.New("not an operator migration receipt")
		}
		if root == "/" {
			migration.hostProvenance = operatorHostRecoveryPending
		}
	}
	return migration, e
}

// Used by the separately supervised manual migration before staging runtime
// trust. This confirms the durable run receipt is already present and tied to
// the consumed activation, without enabling a runtime process.
func verifyOperatorMigrationRunReceipt(release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey) error {
	_, e := VerifyLocalOperatorRunAcceptance("/", release, releaseKey, qualificationKey, time.Now())
	return e
}
