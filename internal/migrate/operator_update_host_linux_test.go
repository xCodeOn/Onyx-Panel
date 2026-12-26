package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func TestLocalOperatorUpdateAcceptanceLifecycle(t *testing.T) {
	root, _, _, qual, now := operatorHostFixture(t)
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	makeRelease := func(version string, seq uint64, panel string) (update.SignedManifest, update.ReleaseIdentity) {
		m := update.Manifest{Format: 1, Version: version, Sequence: seq, Files: []update.Artifact{
			{Path: "bin/onyx-panel", Mode: 0755, Size: int64(len(panel)), SHA256: hash([]byte(panel))},
			{Path: "bin/onyx-updater", Mode: 0755, Size: 1, SHA256: hash([]byte("u"))},
		}}
		s, e := update.Sign(m, priv)
		if e != nil {
			t.Fatal(e)
		}
		_, id, e := s.Verify(pub)
		if e != nil {
			t.Fatal(e)
		}
		return s, update.ReleaseIdentity{Version: version, Sequence: seq, ManifestID: id}
	}
	first, source := makeRelease("4.0.0", 1, "a")
	next, target := makeRelease("4.0.1", 2, "c")
	ack, e := OperatorMigrationAcknowledgment(first, pub)
	if e != nil {
		t.Fatal(e)
	}
	initial, e := PrepareLocalOperatorMigrationAcceptance(root, first, pub, qual, ack, now)
	if e != nil {
		t.Fatal(e)
	}
	updateAck, e := OperatorUpdateAcknowledgment(next, pub, source)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = PrepareLocalOperatorUpdateAcceptance(root, next, pub, qual, source, updateAck, now); e == nil {
		t.Fatal("unconsumed source accepted")
	}
	if _, e = ConsumeLocalOperatorMigrationAcceptance(root, first, pub, qual, now); e != nil {
		t.Fatal(e)
	}
	fetch := &operatorUpdateFixtureFetch{data: map[string][]byte{"bin/onyx-panel": []byte("a"), "bin/onyx-updater": []byte("u")}}
	engine := update.Engine{Root: filepath.Join(root, "opt", "onyx-next"), PublicKey: pub, Fetcher: fetch, Controller: operatorUpdateFixtureController{}}
	if _, e = engine.Apply(context.Background(), first); e != nil {
		t.Fatal(e)
	}

	if _, e = PrepareLocalOperatorUpdateAcceptance(root, next, pub, qual, source, "yes", now); e == nil {
		t.Fatal("generic assent accepted")
	}
	badSource := source
	badSource.ManifestID = strings.Repeat("e", 64)
	badAck, e := OperatorUpdateAcknowledgment(next, pub, badSource)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = PrepareLocalOperatorUpdateAcceptance(root, next, pub, qual, badSource, badAck, now); e == nil {
		t.Fatal("unknown source accepted")
	}
	badSource = source
	badSource.Sequence++
	if _, e = OperatorUpdateAcknowledgment(next, pub, badSource); e == nil {
		t.Fatal("stale target sequence accepted")
	}
	updated, e := PrepareLocalOperatorUpdateAcceptance(root, next, pub, qual, source, updateAck, now)
	if e != nil {
		t.Fatal(e)
	}
	if updated.ReleaseID != target.ManifestID || updated.MachineBinding != initial.MachineBinding || updated.OperatorPublicKeySHA256 == initial.OperatorPublicKeySHA256 {
		t.Fatal(updated, initial)
	}
	if _, e = PrepareLocalOperatorUpdateAcceptance(root, next, pub, qual, source, updateAck, now); e == nil {
		t.Fatal("setup replay accepted")
	}
	path := filepath.Join(root, strings.TrimPrefix(LocalOperatorAcceptancePath, "/"), target.ManifestID)
	oldPath := filepath.Join(root, strings.TrimPrefix(LocalOperatorAcceptancePath, "/"), source.ManifestID)
	nonce, e := os.ReadFile(filepath.Join(path, "machine-nonce"))
	if e != nil {
		t.Fatal(e)
	}
	oldNonce, e := os.ReadFile(filepath.Join(oldPath, "machine-nonce"))
	if e != nil || !bytes.Equal(nonce, oldNonce) {
		t.Fatal("nonce changed", e)
	}
	if _, e = VerifyLocalOperatorRunAcceptance(root, next, pub, qual, now); e == nil {
		t.Fatal("unconsumed target run accepted")
	}
	v, e := VerifyLocalOperatorUpdateAcceptance(root, next, pub, qual, source, now)
	if e != nil {
		t.Fatal(e)
	}
	a, _, ok := v.Identity()
	if !ok || a.Operation != OperatorUpdatePanel || a.Target != target || a.Source != source || a.ExpiresAt != now.Unix()+86400 || v.hostProvenance != operatorPureVerification {
		t.Fatal(a)
	}
	if _, e = NewOperatorRuntimePermit(v); e == nil {
		t.Fatal("read-only update verification activated process")
	}
	if _, e = os.Stat(filepath.Join(path, operatorConsumedFile)); !os.IsNotExist(e) {
		t.Fatal("verification consumed receipt")
	}
	if _, e = VerifyLocalOperatorUpdateAcceptance(root, next, pub, qual, badSource, now); e == nil {
		t.Fatal("wrong installed source accepted")
	}
	if _, e = ConsumeLocalOperatorUpdateAcceptance(root, next, pub, qual, source, now.Add(24*time.Hour)); e == nil {
		t.Fatal("expired activation consumed")
	}
	var wg sync.WaitGroup
	var success atomic.Int32
	for j := 0; j < 2; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := ConsumeLocalOperatorUpdateAcceptance(root, next, pub, qual, source, now)
			if e == nil {
				if v.hostProvenance != operatorPureVerification {
					t.Error("fixture provenance")
				}
				success.Add(1)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatal("expected one consume", success.Load())
	}
	if _, e = ConsumeLocalOperatorUpdateAcceptance(root, next, pub, qual, source, now); e == nil {
		t.Fatal("update replay accepted")
	}
	if _, e = VerifyLocalOperatorUpdateAcceptance(root, next, pub, qual, source, now); e == nil {
		t.Fatal("consumed update appeared pending")
	}
	if _, e = VerifyLocalOperatorConsumedMigration(root, next, pub, qual, now); e == nil {
		t.Fatal("update receipt accepted for migration recovery")
	}
	if _, e = VerifyLocalOperatorConsumedUpdate(root, next, pub, qual, badSource, now); e == nil {
		t.Fatal("wrong consumed source accepted")
	}
	consumed, e := VerifyLocalOperatorConsumedUpdate(root, next, pub, qual, source, now.Add(72*time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	a, _, ok = consumed.Identity()
	if !ok || a.Operation != OperatorUpdatePanel || a.Source != source || consumed.hostProvenance != operatorPureVerification {
		t.Fatal(a)
	}
	if _, e = NewOperatorRuntimePermit(consumed); e == nil {
		t.Fatal("fixture pending recovery activated")
	}
	// Pending recovery only exact already-existing source/target journal and
	// same durable worker identity; malformed/terminal jobs cannot recover.
	journal := operatorPendingUpdateJournal{Previous: source.ManifestID, Next: target.ManifestID, Services: []string{"onyx-panel"}, Phase: "finalizing"}
	var job update.DurableJob
	job.ID = strings.Repeat("a", 32)
	job.EngineRoot = qualifiedReleaseRoot
	job.ReleaseID = target.ManifestID
	job.Version = target.Version
	job.Sequence = target.Sequence
	job.Release.Signed = next
	job.Release.ArtifactsDir = filepath.Join(UpdatePackagesPath, "fixture", "files")
	job.Plan = update.Plan{From: source.Version, To: target.Version, ReleaseID: target.ManifestID}
	receipt := update.WorkerReceipt{ID: job.ID, Phase: "running", Durable: true}
	encode := func(v any) []byte {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	check := func(j operatorPendingUpdateJournal, k update.DurableJob, r update.WorkerReceipt, current string) error {
		return verifyPendingOperatorUpdateIdentity(consumed, encode(j), encode(k), encode(r), pub, current)
	}
	if e = check(journal, job, receipt, "releases/"+target.ManifestID); e != nil {
		t.Fatal(e)
	}
	displayJob := job
	displayJob.Version = "v" + job.Version
	line := append(encode(displayJob), '\n')
	if e = verifyPendingOperatorUpdateIdentity(consumed, encode(journal), line, encode(receipt), pub, "releases/"+target.ManifestID); e != nil {
		t.Fatal("actual queued display version/one LF rejected", e)
	}
	if e = verifyPendingOperatorUpdateIdentity(consumed, encode(journal), append(line, '\n'), encode(receipt), pub, "releases/"+target.ManifestID); e == nil {
		t.Fatal("multiple trailing lines accepted")
	}
	displayJob.Version = "vv" + job.Version
	if e = check(journal, displayJob, receipt, "releases/"+target.ManifestID); e == nil {
		t.Fatal("invalid display version accepted")
	}

	badJournal := journal
	badJournal.Previous = strings.Repeat("e", 64)
	if e = check(badJournal, job, receipt, "releases/"+target.ManifestID); e == nil {
		t.Fatal("unbound journal accepted")
	}
	badJournal = journal
	badJournal.Services = []string{"xray"}
	if e = check(badJournal, job, receipt, "releases/"+target.ManifestID); e == nil {
		t.Fatal("core-service recovery accepted")
	}
	badJob := job
	badJob.ReleaseID = source.ManifestID
	if e = check(journal, badJob, receipt, "releases/"+target.ManifestID); e == nil {
		t.Fatal("wrong durable job accepted")
	}
	badReceipt := receipt
	badReceipt.Phase = "done"
	if e = check(journal, job, badReceipt, "releases/"+target.ManifestID); e == nil {
		t.Fatal("terminal receipt accepted")
	}
	if e = check(journal, job, receipt, "releases/"+strings.Repeat("e", 64)); e == nil {
		t.Fatal("unrelated active pointer accepted")
	}

	for _, release := range []update.SignedManifest{first, next} {
		run, e := VerifyLocalOperatorRunAcceptance(root, release, pub, qual, now.Add(365*24*time.Hour))
		if e != nil {
			t.Fatal(e)
		}
		r, _, ok := run.Identity()
		if !ok || r.Operation != OperatorRunInstalled {
			t.Fatal(r)
		}
	}
	// Old run receipt remains untouched for rollback; no future wildcard.
	fetch.data["bin/onyx-panel"] = []byte("c")
	if _, e = engine.Apply(context.Background(), next); e != nil {
		t.Fatal(e)
	}
	third, thirdID := makeRelease("4.0.2", 3, "d")
	if _, e = VerifyLocalOperatorUpdateAcceptance(root, third, pub, qual, source, now); e == nil {
		t.Fatal("stale actual installed source allowed")
	}
	if _, e = VerifyLocalOperatorUpdateAcceptance(root, third, pub, qual, target, now); e == nil {
		t.Fatal("unaccepted future release admitted")
	}
	thirdAck, e := OperatorUpdateAcknowledgment(third, pub, target)
	if e != nil {
		t.Fatal(e)
	}
	if result, e := PrepareLocalOperatorUpdateAcceptance(root, third, pub, qual, target, thirdAck, now); e != nil || result.ReleaseID != thirdID.ManifestID || result.MachineBinding != initial.MachineBinding {
		t.Fatal(result, e)
	}
	if _, e = VerifyLocalOperatorRunAcceptance(root, first, pub, qual, now); e != nil {
		t.Fatal("old run receipt lost", e)
	}
}

type operatorUpdateFixtureFetch struct{ data map[string][]byte }

func (f *operatorUpdateFixtureFetch) Open(_ context.Context, a update.Artifact) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(f.data[a.Path])), nil
}

type operatorUpdateFixtureController struct{}

func (operatorUpdateFixtureController) Validate(context.Context, string, []string) error { return nil }
func (operatorUpdateFixtureController) Activate(context.Context, string, []string) error { return nil }
func (operatorUpdateFixtureController) Health(context.Context, string, []string) error   { return nil }
func (operatorUpdateFixtureController) Deactivate(context.Context, []string) error       { return nil }
