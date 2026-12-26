package migrate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrationCoreQualificationBindsEntireReleaseAndStatsCore(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	m := MigrationCoreQualification{ReleaseID: strings.Repeat("a", 64), Target: "4.0.0-candidate", TUICSHA256: strings.Repeat("b", 64)}
	raw, e := json.Marshal(m)
	if e != nil {
		t.Fatal(e)
	}
	sig := ed25519.Sign(key, raw)
	if e = VerifyMigrationCoreQualification(raw, sig, pub, m.ReleaseID, m.Target, m.TUICSHA256); e != nil {
		t.Fatal(e)
	}
	for _, x := range [][3]string{{strings.Repeat("c", 64), m.Target, m.TUICSHA256}, {m.ReleaseID, "4.0.1", m.TUICSHA256}, {m.ReleaseID, m.Target, strings.Repeat("d", 64)}} {
		if e = VerifyMigrationCoreQualification(raw, sig, pub, x[0], x[1], x[2]); e == nil {
			t.Fatal("mismatched core receipt accepted")
		}
	}
	p := migrationMetadataProvision{Files: map[string][]byte{XrayDigestPath: []byte(XrayVerifiedBaselineBinarySHA256 + "\n")}}
	if e = p.Apply(nil); !errors.Is(e, ErrProductionLocked) {
		t.Fatal(e)
	}
}

func TestDormantTUICUnitNoVendorShadowOrAliases(t *testing.T) {
	for _, path := range []string{"usr/lib/systemd/system/onyx-panel-tuic.service", "run/systemd/system/onyx-panel-tuic.service.d", "etc/systemd/system/multi-user.target.wants/onyx-panel-tuic.service", "etc/systemd/system/alias.service"} {
		root := t.TempDir()
		if e := dormantUnitMustBeUnclaimed(root); e != nil {
			t.Fatal(e)
		}
		dst := filepath.Join(root, path)
		if e := os.MkdirAll(filepath.Dir(dst), 0700); e != nil {
			t.Fatal(e)
		}
		if strings.HasSuffix(path, ".d") {
			if e := os.Mkdir(dst, 0700); e != nil {
				t.Fatal(e)
			}
		} else if strings.HasSuffix(path, "alias.service") {
			if e := os.Symlink("onyx-panel-tuic.service", dst); e != nil {
				t.Fatal(e)
			}
		} else {
			if e := os.WriteFile(dst, []byte("fixture"), 0600); e != nil {
				t.Fatal(e)
			}
		}
		if e := dormantUnitMustBeUnclaimed(root); e == nil {
			t.Fatal("shadowing unit/alias accepted", path)
		}
	}
}

func TestDormantRollbackMissingUnitRequiresCompleteInactiveReceipt(t *testing.T) {
	good := "LoadState=not-found\nActiveState=inactive\nMainPID=0\n"
	if !dormantMissingInactive(good) {
		t.Fatal("not-found inactive receipt rejected")
	}
	for _, bad := range []string{"LoadState=not-found", "LoadState=not-found\nActiveState=active\nMainPID=12", good + "MainPID=9\n", good + "FragmentPath=/unexpected\n"} {
		if dormantMissingInactive(bad) {
			t.Fatal("unsafe absent unit receipt accepted", bad)
		}
	}
}

func TestDormantTUICRequiresInactiveRegistryAndFreeReservedPort(t *testing.T) {
	for _, row := range []string{`{"users":[{"protocol":"tuic","enabled":true}]}`, `{"users":[{"protocol":"tuic"}]}`} {
		reg, e := preflightObject([]byte(row))
		if e != nil {
			t.Fatal(e)
		}
		x, _ := preflightObject([]byte(`{"inbounds":[]}`))
		if dormantTUICEligible(reg, x) == nil {
			t.Fatal("active legacy user accepted")
		}
	}
	reg, _ := preflightObject([]byte(`{"users":[{"protocol":"tuic","enabled":false}]}`))
	x, _ := preflightObject([]byte(`{"inbounds":[{"tag":"tuic5","protocol":"tuic"}]}`))
	if dormantTUICEligible(reg, x) == nil {
		t.Fatal("old dormant-looking inbound accepted")
	}
	x, _ = preflightObject([]byte(`{"inbounds":[]}`))
	if e := dormantTUICEligible(reg, x); e != nil {
		t.Fatal(e)
	}
	rows := map[string]string{"tcp": "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n0: 0100007F:2767 00000000:0000 0A 0:0 00:0 0 0 0 123\n"}
	port, e := chooseDormantBridgePort(rows)
	if e != nil || port != 10088 {
		t.Fatal(port, e)
	}
}
