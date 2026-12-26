package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func indexBlob(raw []byte) IndexBlob {
	h := sha256.Sum256(raw)
	return IndexBlob{hex.EncodeToString(h[:]), int64(len(raw))}
}

func TestReleaseIndex(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	indexPub, indexPriv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	data := []byte("synthetic artifact")
	b := indexBlob(data)
	m := Manifest{Format: ManifestFormat, Version: "4.0.1", Sequence: 15, Files: []Artifact{
		{Path: "bin/onyx-panel", SHA256: b.SHA256, Size: b.Size, Mode: 0755},
		{Path: "copy/path", SHA256: b.SHA256, Size: b.Size, Mode: 0644},
	}}
	sig, e := Sign(m, priv)
	if e != nil {
		t.Fatal(e)
	}
	// Pure fixture bytes, explicitly not a signed production qualification.
	q, qs := []byte("synthetic receipt"), bytes.Repeat([]byte{7}, 64)
	now := time.Unix(1800000000, 0)
	i := ReleaseIndex{Format: ReleaseIndexFormat, Channel: "stable", OS: "linux", Architecture: "amd64", Generation: 8, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 3600,
		Release:  ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: indexBlob(sig.Manifest).SHA256},
		Manifest: indexBlob(sig.Manifest), ManifestSignature: indexBlob(sig.Signature), Qualification: indexBlob(q), QualificationSignature: indexBlob(qs)}
	sign := func(t *testing.T, i ReleaseIndex) SignedReleaseIndex {
		t.Helper()
		s, e := SignReleaseIndex(i, indexPriv)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := sign(t, i)
	check := IndexCheckpoint{Installed: ReleaseIdentity{Version: "4.0.0-rc1", Sequence: 14, ManifestID: strings.Repeat("a", 64)}}
	v, e := s.Verify(indexPub, now, check)
	if e != nil {
		t.Fatal(e)
	}
	id, gen, indexID := v.IndexCheckpointCandidate()
	if id != i.Release || gen != 8 || !validHash(indexID) {
		t.Fatal("checkpoint identity invalid")
	}
	check.Seen, check.SeenGeneration, check.SeenIndexID = id, gen, indexID
	if _, e = s.Verify(indexPub, now, check); e != nil {
		t.Fatal("identical retry refused", e)
	}
	if _, e = s.Verify(indexPub, now, IndexCheckpoint{Installed: id}); e != nil {
		t.Fatal("installed no-op refused", e)
	}
	refs, e := v.MetadataAssets()
	if e != nil || len(refs) != 4 {
		t.Fatal(refs, e)
	}
	for _, a := range refs {
		if !strings.HasPrefix(a.URL, "https://github.com/xCodeOn/Onyx-Panel/releases/download/4.0.1/Onyx-Panel-4.0.1-linux-amd64-") {
			t.Fatal(a)
		}
	}
	got, assets, e := v.BindManifest(sig, pub, q, qs)
	if e != nil || len(got.Files) != 2 || len(assets) != 1 || !assets[0].Blob.Match(data) || assets[0].Blob.Match([]byte("tampered")) {
		t.Fatal(got, assets, e)
	}
	if assets[0].URL != "https://github.com/xCodeOn/Onyx-Panel/releases/download/4.0.1/artifact-"+b.SHA256+"-"+"18" {
		t.Fatal(assets[0].URL)
	}
	for _, bad := range []struct {
		name  string
		key   ed25519.PublicKey
		s     SignedReleaseIndex
		clock time.Time
		check IndexCheckpoint
	}{
		{"wrong key", pub, s, now, check},
		{"truncated index", indexPub, SignedReleaseIndex{s.Index[:len(s.Index)-1], s.Signature}, now, check},
		{"expired", indexPub, s, now.Add(time.Hour), check},
		{"future", indexPub, s, now.Add(-time.Hour), check},
		{"zero clock", indexPub, s, time.Time{}, check},
		{"missing checkpoint id", indexPub, s, now, IndexCheckpoint{SeenGeneration: 8, Seen: id}},
		{"missing checkpoint generation", indexPub, s, now, IndexCheckpoint{Seen: id, SeenIndexID: indexID}},
		{"higher checkpoint", indexPub, s, now, IndexCheckpoint{SeenGeneration: 9, Seen: id, SeenIndexID: indexID}},
		{"conflicting checkpoint identity", indexPub, s, now, IndexCheckpoint{SeenGeneration: 8, Seen: ReleaseIdentity{"4.0.1", 15, strings.Repeat("a", 64)}, SeenIndexID: indexID}},
		{"older than installed", indexPub, s, now, IndexCheckpoint{Installed: ReleaseIdentity{"4.0.2", 16, strings.Repeat("a", 64)}}},
		{"same seq conflict", indexPub, s, now, IndexCheckpoint{Installed: ReleaseIdentity{"4.0.0", 15, strings.Repeat("a", 64)}}},
		{"same version conflict", indexPub, s, now, IndexCheckpoint{Installed: ReleaseIdentity{"4.0.1", 14, strings.Repeat("a", 64)}}},
		{"rollback despite higher seq", indexPub, s, now, IndexCheckpoint{Installed: ReleaseIdentity{"4.0.2", 14, strings.Repeat("a", 64)}}},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if _, e := bad.s.Verify(bad.key, bad.clock, bad.check); e == nil {
				t.Fatal("unsafe index accepted")
			}
		})
	}
	for _, bad := range []struct {
		name   string
		mutate func(*ReleaseIndex)
	}{
		{"wrong architecture", func(i *ReleaseIndex) { i.Architecture = "arm64" }},
		{"wrong OS", func(i *ReleaseIndex) { i.OS = "darwin" }},
		{"preview channel", func(i *ReleaseIndex) { i.Channel = "preview" }},
		{"prerelease", func(i *ReleaseIndex) { i.Release.Version = "4.0.1-rc1" }},
		{"version path", func(i *ReleaseIndex) { i.Release.Version = "../4.0.1" }},
		{"version leading zero", func(i *ReleaseIndex) { i.Release.Version = "04.0.1" }},
		{"wrong manifest hash", func(i *ReleaseIndex) { i.Manifest.SHA256 = strings.Repeat("a", 64) }},
		{"oversized manifest", func(i *ReleaseIndex) { i.Manifest.Size = maxManifestBytes + 1 }},
		{"wrong signature size", func(i *ReleaseIndex) { i.QualificationSignature.Size = 65 }},
		{"invalid validity interval", func(i *ReleaseIndex) { i.ExpiresAt = i.IssuedAt }},
		{"excessive validity", func(i *ReleaseIndex) { i.ExpiresAt = i.IssuedAt + 8*86400 }},
		{"zero generation", func(i *ReleaseIndex) { i.Generation = 0 }},
	} {
		t.Run(bad.name, func(t *testing.T) {
			badI := i
			bad.mutate(&badI)
			raw, _ := json.Marshal(badI)
			badS := SignedReleaseIndex{raw, ed25519.Sign(indexPriv, indexSignedBytes(raw))}
			if _, e := badS.Verify(indexPub, now, check); e == nil {
				t.Fatal("signed invalid index accepted")
			}
		})
	}
	for _, badRaw := range [][]byte{
		append(append([]byte{}, s.Index...), '\n'),
		[]byte(strings.Replace(string(s.Index), `"format":1`, `"Format":1`, 1)),
		[]byte(strings.Replace(string(s.Index), `"format":1`, `"format":1,"FORMAT":1`, 1)),
		[]byte(strings.Replace(string(s.Index), `"format":1`, `"format":1,"url":"https://evil.example/"`, 1)),
	} {
		if _, e := (SignedReleaseIndex{badRaw, ed25519.Sign(indexPriv, indexSignedBytes(badRaw))}).Verify(indexPub, now, check); e == nil {
			t.Fatal("noncanonical or unknown data accepted")
		}
	}
	renewed := i
	renewed.Generation++
	renewed.ExpiresAt += 600
	if _, e = sign(t, renewed).Verify(indexPub, now, check); e != nil {
		t.Fatal("new generation renewal rejected", e)
	}
	renewed.Generation = i.Generation
	if _, e = sign(t, renewed).Verify(indexPub, now, check); e == nil {
		t.Fatal("generation conflict accepted")
	}
	if _, e = (SignedReleaseIndex{s.Index, ed25519.Sign(indexPriv, s.Index)}).Verify(indexPub, now, check); e == nil {
		t.Fatal("missing signature domain accepted")
	}
	if _, _, e = v.BindManifest(sig, indexPub, q, qs); e == nil {
		t.Fatal("wrong manifest key accepted")
	}
	if _, _, e = v.BindManifest(sig, pub, []byte("wrong"), qs); e == nil {
		t.Fatal("wrong qualification bytes accepted")
	}
	if _, _, e = v.BindManifest(sig, pub, q, bytes.Repeat([]byte{8}, 64)); e == nil {
		t.Fatal("wrong qualification signature accepted")
	}
	if _, _, e = v.BindManifest(SignedManifest{sig.Manifest, bytes.Repeat([]byte{4}, 64)}, pub, q, qs); e == nil {
		t.Fatal("wrong manifest signature accepted")
	}
	mismatch := i
	mismatch.Release.Sequence++
	mismatchV, e := sign(t, mismatch).Verify(indexPub, now, IndexCheckpoint{})
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = mismatchV.BindManifest(sig, pub, q, qs); e == nil {
		t.Fatal("manifest sequence mismatch accepted")
	}
	if _, _, e = (VerifiedReleaseIndex{}).BindManifest(sig, pub, q, qs); e == nil {
		t.Fatal("zero verification accepted")
	}
	if _, e = (VerifiedReleaseIndex{}).MetadataAssets(); e == nil {
		t.Fatal("unverified URL returned")
	}
}
