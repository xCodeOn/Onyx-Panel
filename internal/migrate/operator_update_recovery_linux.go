package migrate

// Read-only pending operator update journal verification. This deliberately
// authorizes no fresh update; it binds a consumed local activation to an
// already-existing exact transaction and its durable worker job.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

type operatorPendingUpdateJournal struct {
	Previous string   `json:"previous,omitempty"`
	Next     string   `json:"next"`
	Services []string `json:"services"`
	Phase    string   `json:"phase,omitempty"`
}

var operatorUpdateJobID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func verifyPendingOperatorUpdateIdentity(v VerifiedOperatorDeploymentAuthorization, journalRaw, jobRaw, receiptRaw []byte, releaseKey ed25519.PublicKey, current string) error {
	a, _, ok := v.Identity()
	if !ok || a.Operation != OperatorUpdatePanel || a.Scope != ScopeOperatorAccepted {
		return errors.New("operator update recovery authorization unavailable")
	}
	var j operatorPendingUpdateJournal
	if json.Unmarshal(journalRaw, &j) != nil {
		return errors.New("invalid operator update journal")
	}
	canonical, e := json.Marshal(j)
	if e != nil || !bytes.Equal(canonical, journalRaw) || j.Previous != a.Source.ManifestID || j.Next != a.Target.ManifestID || !qualifiedUpdateServices(j.Services) {
		return errors.New("operator update journal identity mismatch")
	}
	switch j.Phase {
	case "switching", "finalizing", "rollback", "rollback-finalizing":
	default:
		return errors.New("invalid pending operator update phase")
	}
	if current != "releases/"+j.Previous && current != "releases/"+j.Next {
		return errors.New("operator update current pointer outside transaction")
	}
	var job update.DurableJob
	if json.Unmarshal(jobRaw, &job) != nil {
		return errors.New("invalid operator recovery worker job")
	}
	canonical, e = json.Marshal(job)
	if e != nil || (!bytes.Equal(canonical, jobRaw) && !bytes.Equal(append(append([]byte(nil), canonical...), '\n'), jobRaw)) || !operatorUpdateJobID.MatchString(job.ID) || job.EngineRoot != qualifiedReleaseRoot ||
		job.ReleaseID != a.Target.ManifestID || (job.Version != a.Target.Version && job.Version != "v"+a.Target.Version) || job.Sequence != a.Target.Sequence || job.Plan.ReleaseID != a.Target.ManifestID || job.Plan.To != a.Target.Version || job.Plan.From != a.Source.Version ||
		filepath.Clean(job.Release.ArtifactsDir) != job.Release.ArtifactsDir || filepath.Base(job.Release.ArtifactsDir) != "files" || filepath.Dir(filepath.Dir(job.Release.ArtifactsDir)) != UpdatePackagesPath {
		return errors.New("operator recovery worker job differs")
	}
	m, id, e := job.Release.Signed.Verify(releaseKey)
	if e != nil || id != a.Target.ManifestID || m.Version != a.Target.Version || m.Sequence != a.Target.Sequence {
		return errors.New("operator recovery signed job differs")
	}
	var receipt update.WorkerReceipt
	if json.Unmarshal(receiptRaw, &receipt) != nil {
		return errors.New("invalid operator recovery worker receipt")
	}
	canonical, e = json.Marshal(receipt)
	if e != nil || !bytes.Equal(canonical, receiptRaw) || receipt.ID != job.ID || !receipt.Durable || (receipt.Phase != "running" && receipt.Phase != "interrupted") {
		return errors.New("operator recovery worker receipt differs")
	}
	return nil
}

// VerifyPendingOperatorUpdateRecovery reads only fixed root-owned transaction
// and worker state. It is called by the trial permit constructor exclusively
// after VerifyLocalOperatorConsumedUpdate; production continues to use its
// separate qualified worker path.
func VerifyPendingOperatorUpdateRecovery(v VerifiedOperatorDeploymentAuthorization) error {
	if !operatorTrialBuild || os.Geteuid() != 0 || v.hostProvenance != operatorHostUpdateRecoveryPending {
		return ErrProductionLocked
	}
	journal, e := trustedRootFile(filepath.Join(qualifiedReleaseRoot, ".onyx-update-journal.json"), 1<<20)
	if e != nil {
		return e
	}
	st, e := os.Lstat(filepath.Join(qualifiedReleaseRoot, ".onyx-update-journal.json"))
	if e != nil || st.Mode().Perm() != 0600 {
		return errors.New("unsafe operator update journal mode")
	}
	for _, p := range []string{NativeUpdateJobPath, NativeUpdateReceiptPath} {
		st, e := os.Lstat(p)
		if e != nil || st.Mode().Perm() != 0600 {
			return errors.New("unsafe operator recovery worker state mode")
		}
	}
	job, e := trustedRootFile(NativeUpdateJobPath, 4<<20)
	if e != nil {
		return e
	}
	receipt, e := trustedRootFile(NativeUpdateReceiptPath, 64<<10)
	if e != nil {
		return e
	}
	releaseKey, e := trustedRootFile(ReleasePublicKeyPath, ed25519.PublicKeySize)
	if e != nil {
		return e
	}
	current, e := os.Readlink(filepath.Join(qualifiedReleaseRoot, "current"))
	if e != nil {
		return e
	}
	return verifyPendingOperatorUpdateIdentity(v, journal, job, receipt, ed25519.PublicKey(releaseKey), current)
}
