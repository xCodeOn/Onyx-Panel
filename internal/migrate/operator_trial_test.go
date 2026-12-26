package migrate

import (
	"os"
	"testing"
	"time"
)

// Tests do not activate any real root process or use a real machine key.
func TestOperatorTrialCannotEnableFromFixtureOrPureVerification(t *testing.T) {
	if OperatorLiveExecutionAllowed() || LiveExecutionAllowed() || ProductionAllowed() {
		t.Fatal("trial enabled without local host verification")
	}
	root, r, pub, qual, now := operatorHostFixture(t)
	ack, e := OperatorMigrationAcknowledgment(r, pub)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = PrepareLocalOperatorMigrationAcceptance(root, r, pub, qual, ack, now); e != nil {
		t.Fatal(e)
	}
	v, e := ConsumeLocalOperatorMigrationAcceptance(root, r, pub, qual, now)
	if e != nil {
		t.Fatal(e)
	}
	if v.hostProvenance != operatorPureVerification {
		t.Fatal("fixture receipt acquired host provenance")
	}
	if _, e = NewOperatorRuntimePermit(v); e == nil {
		t.Fatal("fixture activated operator process")
	}
	run, e := VerifyLocalOperatorRunAcceptance(root, r, pub, qual, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewOperatorRuntimePermit(run); e == nil {
		t.Fatal("fixture run receipt activated operator process")
	}
	recovery, e := VerifyLocalOperatorConsumedMigration(root, r, pub, qual, now.Add(time.Hour*10))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewOperatorRuntimePermit(recovery); e == nil {
		t.Fatal("fixture recovery activated operator process")
	}
	// Wrong operation must fail independently of build tag and root status.
	run.hostProvenance = operatorHostMigrationConsumed
	if _, e = NewOperatorRuntimePermit(run); e == nil {
		t.Fatal("wrong handler operation activated")
	}
	if OperatorLiveExecutionAllowed() || LiveExecutionAllowed() {
		t.Fatal("failed activation changed global process state")
	}
	p := &RuntimePermit{operatorTrial: true, target: "4.0.0"}
	if p.OperatorTrial() || p.AllowsLive("4.0.0", "") || p.Allows("4.0.0", "") {
		t.Fatal("fabricated permit accepted")
	}
	if _, ok := p.AuthorityIdentity(); ok {
		t.Fatal("fabricated authority accepted")
	}
	if _, ok := p.ReceiptIdentity(); ok {
		t.Fatal("fabricated qualification accepted")
	}
	if !OperatorTrialBuild() || os.Geteuid() != 0 {
		if _, _, _, _, e = LoadOperatorPanelRuntimePermit(); e == nil {
			t.Fatal("locked panel loader accepted")
		}
	}
}
