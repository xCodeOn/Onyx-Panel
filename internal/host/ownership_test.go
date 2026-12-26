package host

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"golang.org/x/sys/unix"
)

func corePlan() protocols.DeploymentPlan {
	return protocols.DeploymentPlan{SyncXray: true, Steps: []protocols.DeploymentStep{{Action: protocols.DeployXray}}}
}
func TestDeploymentOwnershipPreservation(t *testing.T) {
	ctx := context.Background()
	d, r := deploySetup(t)
	old := []byte(`{"old":1}`)
	data := []byte(`{"new":2}`)
	deployPut(t, d, XrayConfig, old, 0640)
	p, _ := d.path(XrayConfig)
	if os.Geteuid() == 0 {
		if err := os.Chown(p, 12345, 12346); err != nil {
			t.Fatal(err)
		}
	}
	_, _, orig, err := readOwned(p, MaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	report, err := d.Apply(ctx, corePlan(), []Config{{Path: XrayConfig, Data: data}})
	if err != nil || !report.Committed || !matchOwned(p, true, digest(data), 0640, orig) {
		t.Fatalf("commit %+v %v", report, err)
	}
	r.failAction = protocols.DeployXray
	report, err = d.Apply(ctx, corePlan(), []Config{{Path: XrayConfig, Data: old}})
	if err == nil || !report.RolledBack || !matchOwned(p, true, digest(data), 0640, orig) {
		t.Fatalf("rollback %+v %v", report, err)
	}
}
func TestDeploymentTrustedOwnershipForNewConfig(t *testing.T) {
	ctx := context.Background()
	d, _ := deploySetup(t)
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 12345, 12346
	}
	d.Ownership = OwnershipPolicy{XrayConfig: {UID: uid, GID: gid, Mode: 0400}}
	b := []byte(`{}`)
	p, _ := d.path(XrayConfig)
	report, err := d.Apply(ctx, corePlan(), []Config{{Path: XrayConfig, Data: b}})
	if err != nil || !report.Committed || !matchOwned(p, true, digest(b), 0400, &ownerID{uid, gid}) {
		t.Fatalf("new config %+v %v", report, err)
	}
	d.Ownership[PanelData] = FileOwnership{UID: uid, GID: gid, Mode: 0640}
	if _, err = d.Apply(ctx, corePlan(), []Config{{Path: XrayConfig, Data: b}}); err == nil {
		t.Fatal("untrusted path policy accepted")
	}
}
func TestDeploymentMetadataConflictsAndV1Refusal(t *testing.T) {
	ctx := context.Background()
	d, r := deploySetup(t)
	p, _ := d.path(XrayConfig)
	deployPut(t, d, XrayConfig, []byte(`{}`), 0640)
	if err := unix.Setxattr(p, "user.onyx-fixture", []byte("metadata"), 0); err != nil {
		t.Skipf("fixture xattr unsupported: %v", err)
	}
	if _, err := d.Apply(ctx, corePlan(), []Config{{Path: XrayConfig, Data: []byte(`{"new":1}`)}}); err == nil {
		t.Fatal("extended metadata accepted")
	}
	if err := unix.Removexattr(p, "user.onyx-fixture"); err != nil {
		t.Fatal(err)
	}
	r.validateHook = func(_ []StagedConfig) {
		if err := os.Chmod(p, 0400); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Apply(ctx, corePlan(), []Config{{Path: XrayConfig, Data: []byte(`{"new":1}`)}}); err == nil {
		t.Fatal("external mode edit accepted")
	}
	if err := os.MkdirAll(d.dir(), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d.dir(), "journal.json")
	if err := os.WriteFile(path, []byte(`{"format":1,"phase":"prepared","records":[],"runtime":[],"runtime_hash":"0000000000000000000000000000000000000000000000000000000000000000"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.Recover(ctx); err == nil {
		t.Fatal("legacy ambiguous journal accepted")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("legacy journal removed")
	}
}

func TestTransactionDirectoryMetadataRefusesCleanup(t *testing.T) {
	for _, typed := range []bool{false, true} {
		d, _ := deploySetup(t)
		base := d.base()
		path := base.txDir()
		if typed {
			path = d.dir()
		}
		if e := os.MkdirAll(path, 0700); e != nil {
			t.Fatal(e)
		}
		if e := unix.Setxattr(path, "user.onyx-fixture", []byte("metadata"), 0); e != nil {
			t.Skip(e)
		}
		// An unrecognized staged directory is never silently removed.
		var e error
		if typed {
			e = d.Recover(context.Background())
		} else {
			eng, r := setup(t)
			eng.Root = base.Root
			eng.Runner = r
			e = eng.Recover(context.Background())
		}
		if e == nil {
			t.Fatal("transaction directory xattr accepted")
		}
		if _, e = os.Stat(path); e != nil {
			t.Fatal("transaction directory removed")
		}
	}
}
func TestTransactionStateDirectoryMetadataRefusesLock(t *testing.T) {
	d, _ := deploySetup(t)
	if e := os.MkdirAll(d.base().stateDir(), 0700); e != nil {
		t.Fatal(e)
	}
	if e := unix.Setxattr(d.base().stateDir(), "user.onyx-fixture", []byte("metadata"), 0); e != nil {
		t.Skip(e)
	}
	if _, e := d.Apply(context.Background(), corePlan(), []Config{{Path: XrayConfig, Data: []byte("{}")}}); e == nil {
		t.Fatal("unsafe transaction parent accepted")
	}
	if _, e := os.Stat(d.dir()); !os.IsNotExist(e) {
		t.Fatal("staging directory created despite invalid parent")
	}
}

func TestTransactionDirectoryDefaultACLRefused(t *testing.T) {
	d, _ := deploySetup(t)
	state := d.base().stateDir()
	if e := os.MkdirAll(state, 0700); e != nil {
		t.Fatal(e)
	}
	// Linux POSIX default ACL xattr format v2, basic owner/group/other
	// does not require an unmapped named user in a private namespace.
	acl := make([]byte, 4+3*8)
	binary.LittleEndian.PutUint32(acl, 2)
	for i, rec := range []struct {
		tag, perm uint16
		id        uint32
	}{{1, 7, 0xffffffff}, {4, 5, 0xffffffff}, {32, 0, 0xffffffff}} {
		row := acl[4+i*8:]
		binary.LittleEndian.PutUint16(row, rec.tag)
		binary.LittleEndian.PutUint16(row[2:], rec.perm)
		binary.LittleEndian.PutUint32(row[4:], rec.id)
	}
	if e := unix.Setxattr(state, "system.posix_acl_default", acl, 0); e != nil {
		t.Skipf("fixture default ACL unavailable: %v", e)
	}
	if _, e := d.Apply(context.Background(), corePlan(), []Config{{Path: XrayConfig, Data: []byte("{}")}}); e == nil {
		t.Fatal("default ACL accepted")
	}
	if _, e := os.Stat(d.dir()); !os.IsNotExist(e) {
		t.Fatal("candidate created under default ACL")
	}
}
