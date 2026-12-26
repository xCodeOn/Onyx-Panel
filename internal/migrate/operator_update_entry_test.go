package migrate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func TestOperatorPanelOnlyUpdateContract(t *testing.T) {
	old := operatorLegacyTestManifest()
	makeNext := func() update.Manifest {
		m := operatorLegacyTestManifest()
		m.Sequence++
		m.Version = "4.0.1"
		m.Files[0].SHA256 = strings.Repeat("9", 64)
		return m
	}
	if e := validateOperatorPanelOnlyUpdate(old, makeNext()); e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct {
		name   string
		mutate func(*update.Manifest)
	}{
		{"relay replaced", func(m *update.Manifest) { m.Files[3].SHA256 = strings.Repeat("8", 64) }},
		{"relay size changed", func(m *update.Manifest) { m.Files[3].Size++ }},
		{"font changed", func(m *update.Manifest) { m.Files[4].Size++ }},
		{"core added", func(m *update.Manifest) {
			m.Files = append(m.Files, update.Artifact{Path: operatorTUICAssetPath, Mode: 0755, Size: 40820898, SHA256: operatorTUICAssetSHA256})
		}},
		{"unknown core", func(m *update.Manifest) {
			m.Files = append(m.Files, update.Artifact{Path: "assets/foreign", Mode: 0755, Size: 10, SHA256: strings.Repeat("1", 64)})
		}},
		{"downgrade", func(m *update.Manifest) { m.Sequence = old.Sequence }},
		{"same version", func(m *update.Manifest) { m.Version = old.Version }},
	} {
		t.Run(x.name, func(t *testing.T) {
			m := makeNext()
			x.mutate(&m)
			if validateOperatorPanelOnlyUpdate(old, m) == nil {
				t.Fatal("unsafe update accepted")
			}
		})
	}
}

func TestOperatorUpdateCanonicalJob(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	m := operatorLegacyTestManifest()
	m.Version = "4.0.1"
	m.Sequence = 2
	signed, e := update.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	_, id, e := signed.Verify(pub)
	if e != nil {
		t.Fatal(e)
	}
	job := update.DurableJob{ID: strings.Repeat("a", 32), Version: "v4.0.1", Sequence: 2, ReleaseID: id, EngineRoot: qualifiedReleaseRoot, Created: time.Now().Unix(), Plan: update.Plan{From: "4.0.0", To: "4.0.1", ReleaseID: id, Services: []string{"onyx-panel"}}}
	job.Release.Signed = signed
	job.Release.ArtifactsDir = UpdatePackagesPath + "/local-4.0.1/files"
	encoded := func(v update.DurableJob) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	raw := encoded(job)
	if _, _, e = validateOperatorUpdateJob(raw, pub); e != nil {
		t.Fatal(e)
	}
	if _, _, e = validateOperatorUpdateJob(append(append([]byte(nil), raw...), '\n'), pub); e != nil {
		t.Fatal("canonical UI JSON with one LF rejected", e)
	}
	if _, _, e = validateOperatorUpdateJob(append(append([]byte(nil), raw...), '\n', '\n'), pub); e == nil {
		t.Fatal("noncanonical accepted")
	}
	for _, x := range []struct {
		name   string
		mutate func(*update.DurableJob)
	}{
		{"double v label", func(j *update.DurableJob) { j.Version = "vv4.0.1" }},
		{"foreign source", func(j *update.DurableJob) { j.Release.ArtifactsDir = "/tmp/other/files" }},
		{"indexed source", func(j *update.DurableJob) { j.Release.ArtifactsDir = UpdatePackagesPath + "/indexed-4.0.1/files" }},
		{"nested source", func(j *update.DurableJob) { j.Release.ArtifactsDir = UpdatePackagesPath + "/a/b/files" }},
		{"foreign service", func(j *update.DurableJob) { j.Plan.Services = []string{"caddy"} }},
		{"altered sequence", func(j *update.DurableJob) { j.Sequence++ }},
		{"altered manifest ID", func(j *update.DurableJob) { j.ReleaseID = strings.Repeat("f", 64) }},
		{"no-op mislabeled", func(j *update.DurableJob) { j.Plan.NoOp = true }},
	} {
		t.Run(x.name, func(t *testing.T) {
			bad := job
			x.mutate(&bad)
			if _, _, e := validateOperatorUpdateJob(encoded(bad), pub); e == nil {
				t.Fatal("invalid job accepted")
			}
		})
	}
}

func TestOperatorUpdateDefaultGate(t *testing.T) {
	if !OperatorTrialBuild() {
		if _, e := RunOperatorUpdateJob(context.Background()); e != ErrProductionLocked {
			t.Fatal(e)
		}
		if _, e := ShowLocalOperatorUpdateAcknowledgment(context.Background(), "/not/a/package"); e != ErrProductionLocked {
			t.Fatal(e)
		}
		if _, e := PrepareLocalOperatorUpdate(context.Background(), "/not/a/package", "false"); e != ErrProductionLocked {
			t.Fatal(e)
		}
	}
}
