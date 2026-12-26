package backup

import (
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func transactionFixture(t *testing.T, root string) *Archive {
	t.Helper()
	blob, e := Build(root, "d", "v", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	a, e := Parse(blob)
	if e != nil {
		t.Fatal(e)
	}
	a.Files["panel/api.key"] = []byte("new")
	a.Files["panel/site-draft.html"] = []byte("new draft")
	a.Files["panel/data.json"] = []byte(`{"token":"new"}`)
	return a
}
func assertOld(t *testing.T, r string) {
	t.Helper()
	p, _ := destination(r, "panel/api.key")
	b, e := os.ReadFile(p)
	if e != nil || string(b) != "old" {
		t.Fatal("old data lost", e)
	}
	st, e := os.Stat(p)
	if e != nil || st.Mode().Perm() != 0640 {
		t.Fatal("old permissions lost", e)
	}
	p, _ = destination(r, "panel/site-draft.html")
	if _, e = os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("new file remains")
	}
}
func TestDurableRuntimeRollback(t *testing.T) {
	r := fixture(t)
	p, _ := destination(r, "panel/api.key")
	if e := os.Chmod(p, 0640); e != nil {
		t.Fatal(e)
	}
	a := transactionFixture(t, r)
	calls := 0
	h := RestoreHooks{Reconcile: func(RestorePlan) error {
		b, _ := os.ReadFile(p)
		if string(b) != "new" {
			t.Fatal("runtime did not see new data")
		}
		return errors.New("runtime failed")
	}, Rollback: func() error { calls++; assertOld(t, r); return errors.New("runtime unavailable") }}
	if snapshot, e := ApplyDurable(r, "d", "v", a, time.Now(), h); e == nil || snapshot == "" || calls != 1 {
		t.Fatal(snapshot, e, calls)
	}
	assertOld(t, r)
	if _, e := os.Stat(filepath.Join(r, restoreJournal)); e != nil {
		t.Fatal("lost recovery journal", e)
	}
	if _, e := Apply(r, "d", "v", a, time.Now(), nil); e == nil {
		t.Fatal("legacy bypassed runtime gate")
	}
	if e := RecoverDurable(r, RestoreHooks{Rollback: func() error { calls++; assertOld(t, r); return nil }}); e != nil || calls != 2 {
		t.Fatal(e, calls)
	}
	if _, e := os.Stat(filepath.Join(r, restoreJournal)); !os.IsNotExist(e) {
		t.Fatal("journal remains")
	}
	if _, e := ApplyDurable(r, "d", "v", a, time.Now(), RestoreHooks{}); e == nil {
		t.Fatal("accepted missing callbacks")
	}
	if _, e := ApplyDurable(r, "d", "v", a, time.Now(), RestoreHooks{Reconcile: func(RestorePlan) error { return nil }, Rollback: func() error { t.Fatal("unexpected rollback"); return nil }}); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "new" {
		t.Fatal("not committed")
	}
}
func TestDurableCrashRecovery(t *testing.T) {
	if r := os.Getenv("ONYX_RESTORE_CRASH_FIXTURE"); r != "" {
		a := transactionFixture(t, r)
		_, _ = ApplyDurable(r, "d", "v", a, time.Now(), RestoreHooks{Reconcile: func(RestorePlan) error { os.Exit(73); return nil }, Rollback: func() error { return nil }})
		os.Exit(74)
	}
	r := fixture(t)
	p, _ := destination(r, "panel/api.key")
	if e := os.Chmod(p, 0640); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDurableCrashRecovery$")
	cmd.Env = append(os.Environ(), "ONYX_RESTORE_CRASH_FIXTURE="+r)
	e := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 73 {
		t.Fatal("child did not reach crash point", e)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "new" {
		t.Fatal("child did not install data")
	}
	j := filepath.Join(r, restoreJournal)
	st, e := os.Stat(j)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("journal not private", e)
	}
	if e = RecoverDurable(r, RestoreHooks{}); e == nil {
		t.Fatal("missing runtime rollback accepted")
	}
	if e = RecoverDurable(r, RestoreHooks{Rollback: func() error { assertOld(t, r); return nil }}); e != nil {
		t.Fatal(e)
	}
	assertOld(t, r)
	if e = RecoverDurable(r, RestoreHooks{}); e != nil {
		t.Fatal("recovery not idempotent", e)
	}
}
func TestDurableJournalIntegrityAndSymlink(t *testing.T) {
	r := fixture(t)
	p, _ := destination(r, "panel/api.key")
	outside := filepath.Join(t.TempDir(), "untouched")
	if e := os.WriteFile(outside, []byte("untouched"), 0600); e != nil {
		t.Fatal(e)
	}
	a := transactionFixture(t, r)
	if e := os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(outside, p); e != nil {
		t.Fatal(e)
	}
	if _, e := Apply(r, "d", "v", a, time.Now(), nil); e == nil {
		t.Fatal("symlink accepted")
	}
	b, _ := os.ReadFile(outside)
	if string(b) != "untouched" {
		t.Fatal("outside changed")
	}
	if e := os.WriteFile(filepath.Join(r, restoreJournal), []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := RecoverDurable(r, RestoreHooks{}); e == nil {
		t.Fatal("corrupt journal accepted")
	}
	if _, e := Apply(r, "d", "v", a, time.Now(), nil); e == nil {
		t.Fatal("overwrite corrupt journal")
	}
}
func TestDurableCommittedRecovery(t *testing.T) {
	r := fixture(t)
	e := withRestore(r, func(s *rooted) error {
		return saveJournal(s, journal{Version: journalVersion, Runtime: true, Committed: true, Entries: []oldEntry{{Name: "panel/api.key", Exists: true, Mode: 0600, Data: []byte("other"), Owner: processOwner(), InstallOwner: processOwner(), InstallMode: 0600, InstallSHA: restoreDigest([]byte("new"))}}})
	})
	if e != nil {
		t.Fatal(e)
	}
	if e = RecoverDurable(r, RestoreHooks{}); e != nil {
		t.Fatal(e)
	}
	p, _ := destination(r, "panel/api.key")
	b, _ := os.ReadFile(p)
	if string(b) != "old" {
		t.Fatal("committed recovery reverted files")
	}
}
func TestDurableCrashMidWrite(t *testing.T) {
	if r := os.Getenv("ONYX_RESTORE_MID_FIXTURE"); r != "" {
		_ = withRestore(r, func(s *rooted) error {
			j := journal{Version: journalVersion, Runtime: true, Entries: []oldEntry{{Name: "panel/api.key", Exists: true, Mode: 0640, Data: []byte("old"), Owner: processOwner(), InstallOwner: processOwner(), InstallMode: 0600, InstallSHA: restoreDigest([]byte("new"))}, {Name: "panel/site-draft.html", InstallOwner: processOwner(), InstallMode: 0600, InstallSHA: restoreDigest([]byte("new draft"))}}}
			if e := saveJournal(s, j); e != nil {
				return e
			}
			if e := s.write(restoreDir+"/api.key", []byte("new"), 0600); e != nil {
				return e
			}
			os.Exit(75)
			return nil
		})
		os.Exit(76)
	}
	r := fixture(t)
	p, _ := destination(r, "panel/api.key")
	if e := os.Chmod(p, 0640); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDurableCrashMidWrite$")
	cmd.Env = append(os.Environ(), "ONYX_RESTORE_MID_FIXTURE="+r)
	e := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 75 {
		t.Fatal(e)
	}
	if e = RecoverDurable(r, RestoreHooks{Rollback: func() error { assertOld(t, r); return nil }}); e != nil {
		t.Fatal(e)
	}
	assertOld(t, r)
}

func TestRestoreLockRejectsHardlinkWithoutChmod(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, restoreDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "unrelated")
	if err := os.WriteFile(target, []byte("do not modify"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, filepath.Join(dir, "restore.lock")); err != nil {
		t.Fatal(err)
	}
	if err := RecoverDurable(root, RestoreHooks{}); err == nil {
		t.Fatal("linked lock accepted")
	}
	fi, err := os.Stat(target)
	if err != nil || fi.Mode().Perm() != 0644 {
		t.Fatal("unrelated file permissions changed", err)
	}
}
func ownerAt(t *testing.T, p string) *fileOwner {
	t.Helper()
	var st syscall.Stat_t
	if e := syscall.Stat(p, &st); e != nil {
		t.Fatal(e)
	}
	return statOwner(&st)
}
func TestRestorePreservesUIDGIDXrayMode(t *testing.T) {
	r := fixture(t)
	put(t, r, "onyx-xray/config.json", `{"old":1}`)
	p, _ := destination(r, "onyx-xray/config.json")
	if e := os.Chmod(p, 0640); e != nil {
		t.Fatal(e)
	}
	// Different numeric IDs are exercised when test privileges allow it. Never
	// touch any path outside this temp fixture.
	if os.Geteuid() == 0 {
		if e := os.Chown(p, 0, 12346); e != nil {
			t.Fatal(e)
		}
	}
	owner := ownerAt(t, p)
	a := transactionFixture(t, r)
	a.Files["onyx-xray/config.json"] = []byte(`{"new":2}`)
	if _, e := Apply(r, "d", "v", a, time.Now(), nil); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(p)
	st, _ := os.Stat(p)
	if string(b) != `{"new":2}` || st.Mode().Perm() != 0640 || !sameOwner(owner, ownerAt(t, p)) {
		t.Fatal("commit ownership/mode changed")
	}
	a.Files["onyx-xray/config.json"] = []byte(`{"other":3}`)
	if _, e := Apply(r, "d", "v", a, time.Now(), func(RestorePlan) error { return errors.New("validation failed") }); e == nil {
		t.Fatal("expected rollback")
	}
	b, _ = os.ReadFile(p)
	st, _ = os.Stat(p)
	if string(b) != `{"new":2}` || st.Mode().Perm() != 0640 || !sameOwner(owner, ownerAt(t, p)) {
		t.Fatal("rollback ownership/mode changed")
	}
}
func TestRestoreNewXrayOwnershipRequiresTrustedPolicy(t *testing.T) {
	r := fixture(t)
	a := transactionFixture(t, r)
	a.Files["onyx-xray/config.json"] = []byte(`{}`)
	p, _ := destination(r, "onyx-xray/config.json")
	if _, e := Apply(r, "d", "v", a, time.Now(), nil); e == nil {
		t.Fatal("new Xray fallback allowed")
	}
	if _, e := os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("untrusted Xray created")
	}
	h := RestoreHooks{Ownership: &RestoreOwnership{XrayGID: -1}, Reconcile: func(RestorePlan) error { return nil }, Rollback: func() error { return nil }}
	if _, e := ApplyDurable(r, "d", "v", a, time.Now(), h); e == nil {
		t.Fatal("invalid group accepted")
	}
	h.Ownership.XrayGID = 12346
	if err := os.MkdirAll(filepath.Dir(p), 0750); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(filepath.Dir(p), 0, h.Ownership.XrayGID); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Dir(p), 0750); err != nil {
			t.Fatal(err)
		}
	}
	_, e := ApplyDurable(r, "d", "v", a, time.Now(), h)
	if os.Geteuid() != 0 {
		if e == nil {
			t.Fatal("unprivileged restore silently substituted ownership")
		}
		if _, e = os.Stat(p); !os.IsNotExist(e) {
			t.Fatal("wrong-owner Xray persisted")
		}
		return
	}
	if e != nil {
		t.Fatal(e)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0640 || !sameOwner(ownerAt(t, p), &fileOwner{0, h.Ownership.XrayGID}) {
		t.Fatal("new Xray ownership not root:trusted-group")
	}
}
func TestRestoreMetadataAndExternalOwnerConflict(t *testing.T) {
	r := fixture(t)
	p, _ := destination(r, "panel/api.key")
	a := transactionFixture(t, r)
	if e := unix.Setxattr(p, "user.onyx-fixture", []byte("metadata"), 0); e != nil {
		t.Skipf("fixture xattr unsupported: %v", e)
	}
	if _, e := Apply(r, "d", "v", a, time.Now(), nil); e == nil {
		t.Fatal("xattr silently discarded")
	}
	v := make([]byte, 32)
	n, e := unix.Getxattr(p, "user.onyx-fixture", v)
	if e != nil || string(v[:n]) != "metadata" {
		t.Fatal("xattr changed", e)
	}
	if e = unix.Removexattr(p, "user.onyx-fixture"); e != nil {
		t.Fatal(e)
	}
	outside := filepath.Join(r, "unrelated")
	if e = os.WriteFile(outside, []byte("outside"), 0644); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(outside, p); e != nil {
		t.Fatal(e)
	}
	if _, e = Apply(r, "d", "v", a, time.Now(), nil); e == nil {
		t.Fatal("hardlinked destination accepted")
	}
	b, _ := os.ReadFile(outside)
	if string(b) != "outside" {
		t.Fatal("outside changed")
	}
	if e = os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, []byte("outside replacement"), 0600); e != nil {
		t.Fatal(e)
	}
	// Simulate a changed owner from a journal captured before an external
	// replacement. This checks conflict without needing privileged chown.
	unexpected := &fileOwner{os.Geteuid() + 1, os.Getegid()}
	if e = withRestore(r, func(s *rooted) error {
		return saveJournal(s, journal{Version: journalVersion, Entries: []oldEntry{{Name: "panel/api.key", Exists: true, Mode: 0640, Data: []byte("old"), Owner: unexpected, InstallOwner: unexpected, InstallMode: 0600, InstallSHA: restoreDigest([]byte("new"))}}})
	}); e != nil {
		t.Fatal(e)
	}
	if e = RecoverDurable(r, RestoreHooks{}); e == nil {
		t.Fatal("external owner conflict overwritten")
	}
	b, _ = os.ReadFile(p)
	if string(b) != "outside replacement" {
		t.Fatal("foreign target overwritten")
	}
	if _, e = os.Stat(filepath.Join(r, restoreJournal)); e != nil {
		t.Fatal("conflict lost journal", e)
	}
}
func TestRestoreRejectsAmbiguousLegacyJournal(t *testing.T) {
	r := fixture(t)
	e := withRestore(r, func(s *rooted) error {
		return saveJournal(s, journal{Version: 1, Entries: []oldEntry{{Name: "panel/api.key", Exists: true, Mode: 0600, Data: []byte("old")}}})
	})
	if e != nil {
		t.Fatal(e)
	}
	if e = RecoverDurable(r, RestoreHooks{}); e == nil {
		t.Fatal("legacy journal without ownership accepted")
	}
	if _, e = os.Stat(filepath.Join(r, restoreJournal)); e != nil {
		t.Fatal("ambiguous journal discarded")
	}
}
func TestRestoreRejectsInheritedDefaultACL(t *testing.T) {
	r := fixture(t)
	put(t, r, "onyx-xray/config.json", `{"old":1}`)
	p, _ := destination(r, "onyx-xray/config.json")
	if e := os.Chmod(p, 0640); e != nil {
		t.Fatal(e)
	}
	a := transactionFixture(t, r)
	a.Files["onyx-xray/config.json"] = []byte(`{"new":2}`)
	// Linux POSIX default ACL xattr, version 2. Basic owner/group/other
	// entries avoid requiring a second mapped UID in a user namespace.
	acl := make([]byte, 4+3*8)
	binary.LittleEndian.PutUint32(acl, 2)
	entries := [][3]uint32{{1, 7, 0xffffffff}, {4, 5, 0xffffffff}, {32, 0, 0xffffffff}}
	for i, x := range entries {
		off := 4 + i*8
		binary.LittleEndian.PutUint16(acl[off:], uint16(x[0]))
		binary.LittleEndian.PutUint16(acl[off+2:], uint16(x[1]))
		binary.LittleEndian.PutUint32(acl[off+4:], x[2])
	}
	if e := unix.Setxattr(filepath.Dir(p), "system.posix_acl_default", acl, 0); e != nil {
		t.Skipf("fixture default ACL unsupported: %v", e)
	}
	if _, e := Apply(r, "d", "v", a, time.Now(), nil); e == nil {
		t.Fatal("inherited default ACL accepted")
	}
	b, _ := os.ReadFile(p)
	if string(b) != `{"old":1}` {
		t.Fatal("file modified despite ACL preflight")
	}
	if _, e := os.Stat(filepath.Join(r, restoreJournal)); !os.IsNotExist(e) {
		t.Fatal("journal created before invalid metadata rejected")
	}
}
func TestRestoreDirectoryACLListParser(t *testing.T) {
	if e := validateDirectoryACLNames([]byte("user.marker\x00system.posix_acl_default\x00")); e == nil {
		t.Fatal("default ACL name accepted")
	}
	if e := validateDirectoryACLNames([]byte("user.marker\x00")); e != nil {
		t.Fatal(e)
	}
	if e := validateDirectoryACLNames([]byte("user.marker")); e == nil {
		t.Fatal("malformed xattr list accepted")
	}
}
func TestRestoreSameOwnerExternalEditRetainsJournal(t *testing.T) {
	r := fixture(t)
	p, _ := destination(r, "panel/api.key")
	a := transactionFixture(t, r)
	_, e := Apply(r, "d", "v", a, time.Now(), func(RestorePlan) error {
		if e := os.WriteFile(p, []byte("external edit"), 0600); e != nil {
			t.Fatal(e)
		}
		return errors.New("stop")
	})
	if e == nil {
		t.Fatal("concurrent edit not detected")
	}
	b, _ := os.ReadFile(p)
	if string(b) != "external edit" {
		t.Fatal("external data overwritten")
	}
	if _, e = os.Stat(filepath.Join(r, restoreJournal)); e != nil {
		t.Fatal("conflict lost journal", e)
	}
	if e = RecoverDurable(r, RestoreHooks{}); e == nil {
		t.Fatal("recovery overwrote unexpected content")
	}
	if e = os.WriteFile(p, []byte("new"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = RecoverDurable(r, RestoreHooks{}); e != nil {
		t.Fatal(e)
	}
	b, _ = os.ReadFile(p)
	if string(b) != "old" {
		t.Fatal("rollback lost original")
	}
}
func TestExternalJournalRequiresExactJobAndQuiescence(t *testing.T) {
	r := fixture(t)
	p, _ := destination(r, "panel/api.key")
	a := transactionFixture(t, r)
	h := RestoreHooks{ExternalID: strings.Repeat("a", 32), Reconcile: func(RestorePlan) error { return errors.New("health failed") }, BeforeRollback: func() error { return errors.New("candidate still running") }, Rollback: func() error { return nil }, OnCommitted: func() error { return nil }, OnRolledBack: func() error { return nil }}
	if _, e := ApplyDurable(r, "d", "v", a, time.Now(), h); e == nil {
		t.Fatal("failed runtime not reported")
	}
	b, _ := os.ReadFile(p)
	if string(b) != "new" {
		t.Fatal("files rolled back before quiescence")
	}
	h.BeforeRollback = func() error { return nil }
	wrong := h
	wrong.ExternalID = strings.Repeat("b", 32)
	if e := RecoverDurable(r, wrong); e == nil {
		t.Fatal("wrong external receipt recovered journal")
	}
	if e := RecoverDurable(r, RestoreHooks{Rollback: func() error { return nil }}); e == nil {
		t.Fatal("ordinary recovery bypassed external callbacks")
	}
	if e := RecoverDurable(r, h); e != nil {
		t.Fatal(e)
	}
	b, _ = os.ReadFile(p)
	if string(b) != "old" {
		t.Fatal("authorized rollback failed")
	}
}
func TestExternalRestoreNeverImplicitlyRecoversUnrelatedJournal(t *testing.T) {
	r := fixture(t)
	p, _ := destination(r, "panel/api.key")
	a := transactionFixture(t, r)
	e := withRestore(r, func(s *rooted) error {
		return saveJournal(s, journal{Version: journalVersion, Entries: []oldEntry{{Name: "panel/api.key", Exists: true, Mode: 0600, Data: []byte("old"), Owner: processOwner(), InstallOwner: processOwner(), InstallMode: 0600, InstallSHA: restoreDigest([]byte("new"))}}})
	})
	if e != nil {
		t.Fatal(e)
	}
	h := RestoreHooks{ExternalID: strings.Repeat("c", 32), Reconcile: func(RestorePlan) error { t.Fatal("unrelated transaction applied"); return nil }, Rollback: func() error { t.Fatal("unrelated transaction rolled back"); return nil }, BeforeRollback: func() error { return nil }, OnCommitted: func() error { return nil }, OnRolledBack: func() error { return nil }}
	if _, e = ApplyDurable(r, "d", "v", a, time.Now(), h); e == nil {
		t.Fatal("external apply consumed unrelated journal")
	}
	if e = RecoverDurable(r, h); e == nil {
		t.Fatal("external recovery consumed unrelated journal")
	}
	if _, e = os.Stat(filepath.Join(r, restoreJournal)); e != nil {
		t.Fatal("unrelated journal removed")
	}
	b, _ := os.ReadFile(p)
	if string(b) != "old" {
		t.Fatal("unrelated state modified")
	}
}

func TestDeferredDerivedCrashBeforeTypedReconcile(t *testing.T) {
	id := strings.Repeat("a", 32)
	oldX := `{"inbounds":[{"port":1234}]}`
	newX := `{"inbounds":[{"port":9999}]}`
	oldAWG := `{"old":1}`
	newAWG := `{"new":2}`
	awg := "onyx-panel/awg/0123456789abcdef.json"
	hooks := func(rollback func() error) RestoreHooks {
		return RestoreHooks{ExternalID: id, DeferDerived: true, BeforeRollback: func() error { return nil }, OnCommitted: func() error { return nil }, OnRolledBack: func() error { return nil }, Rollback: rollback}
	}
	assertDerivedOld := func(r string) {
		t.Helper()
		for name, want := range map[string]string{"onyx-xray/config.json": oldX, awg: oldAWG} {
			p, _ := destination(r, name)
			b, e := os.ReadFile(p)
			if e != nil || string(b) != want {
				t.Fatal("raw derived archive published before typed reconciliation", name, e)
			}
		}
	}
	if r := os.Getenv("ONYX_DEFERRED_DERIVED_CRASH"); r != "" {
		a := transactionFixture(t, r)
		a.Files["onyx-xray/config.json"] = []byte(newX)
		a.Files[awg] = []byte(newAWG)
		h := hooks(func() error { return nil })
		h.Reconcile = func(RestorePlan) error { assertDerivedOld(r); os.Exit(84); return nil }
		_, _ = ApplyDurable(r, "d", "v", a, time.Now(), h)
		os.Exit(85)
	}
	r := fixture(t)
	put(t, r, "onyx-xray/config.json", oldX)
	put(t, r, awg, oldAWG)
	p, _ := destination(r, "onyx-xray/config.json")
	if e := os.Chmod(p, 0640); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDeferredDerivedCrashBeforeTypedReconcile$")
	cmd.Env = append(os.Environ(), "ONYX_DEFERRED_DERIVED_CRASH="+r)
	var exit *exec.ExitError
	e := cmd.Run()
	if !errors.As(e, &exit) || exit.ExitCode() != 84 {
		t.Fatal("did not crash at typed reconcile boundary", e)
	}
	assertDerivedOld(r)
	h := hooks(func() error { assertDerivedOld(r); return nil })
	if e = RecoverDurable(r, h); e != nil {
		t.Fatal(e)
	}
	assertDerivedOld(r)
}
