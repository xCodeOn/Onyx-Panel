package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestIndexedArtifactStage(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	data, other := []byte("synthetic changed artifact"), []byte("untouched")
	b, c := indexBlob(data), indexBlob(other)
	m := Manifest{Format: 1, Version: "4.0.1", Sequence: 2, Files: []Artifact{
		{Path: "bin/panel", SHA256: b.SHA256, Size: b.Size, Mode: 0755},
		{Path: "bin/helper", SHA256: b.SHA256, Size: b.Size, Mode: 0755},
		{Path: "bin/unchanged", SHA256: c.SHA256, Size: c.Size, Mode: 0755},
	}}
	sm, e := Sign(m, priv)
	if e != nil {
		t.Fatal(e)
	}
	q, qs := []byte("synthetic receipt"), bytes.Repeat([]byte{7}, 64)
	now := time.Unix(1800000000, 0)
	i := ReleaseIndex{Format: 1, Channel: "stable", OS: "linux", Architecture: "amd64", Generation: 2, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 600,
		Release: ReleaseIdentity{m.Version, m.Sequence, indexBlob(sm.Manifest).SHA256}, Manifest: indexBlob(sm.Manifest), ManifestSignature: indexBlob(sm.Signature), Qualification: indexBlob(q), QualificationSignature: indexBlob(qs)}
	si, e := SignReleaseIndex(i, priv)
	if e != nil {
		t.Fatal(e)
	}
	v, e := si.Verify(pub, now, IndexCheckpoint{})
	if e != nil {
		t.Fatal(e)
	}
	name := indexedArtifactName(b)
	origin := releaseIndexOrigin + "4.0.1/" + name
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-Fixture-Original-URL") != origin || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Accept-Encoding") != "identity" {
			t.Error("wrong staged artifact request")
			http.Error(w, "bad", 400)
			return
		}
		w.Write(data)
	}))
	defer server.Close()
	fixtureURL, _ := url.Parse(server.URL)
	rt := indexRoundTripper(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.Header.Set("X-Fixture-Original-URL", r.URL.String())
		clone.URL = fixtureURL
		clone.Host = fixtureURL.Host
		return server.Client().Transport.RoundTrip(clone)
	})
	ctx := context.Background()
	dir := privateCheckpointFixtureDir(t)
	stage := func(client *http.Client, dir string, paths ...string) (IndexedArtifactStageReport, error) {
		return stageIndexedArtifacts(ctx, client, dir, v, sm, pub, q, qs, paths)
	}
	client := releaseMetadataClient(rt)
	r, e := stage(client, dir, "bin/panel", "bin/helper")
	if e != nil || r.Downloaded != 1 || r.Reused != 0 || r.Bytes != b.Size || calls.Load() != 1 {
		t.Fatal(r, e, calls.Load())
	}
	got, e := os.ReadFile(filepath.Join(dir, name))
	if e != nil || !bytes.Equal(got, data) {
		t.Fatal(got, e)
	}
	if st, e := os.Stat(filepath.Join(dir, name)); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, e)
	}
	r, e = stage(client, dir, "bin/helper")
	if e != nil || r.Reused != 1 || r.Downloaded != 0 || calls.Load() != 1 {
		t.Fatal(r, e)
	}
	if files, _ := os.ReadDir(dir); len(files) != 1 {
		t.Fatal("unselected artifact or temp file written")
	}
	if _, e = stage(client, dir, "bin/unknown"); e == nil {
		t.Fatal("unknown selection")
	}
	if _, e = stage(client, dir, "bin/panel", "bin/panel"); e == nil {
		t.Fatal("duplicate selection")
	}
	if _, e = stage(client, dir); e == nil {
		t.Fatal("empty selection")
	}
	if e = os.WriteFile(filepath.Join(dir, name), bytes.Repeat([]byte{4}, len(data)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = stage(client, dir, "bin/panel"); e == nil || calls.Load() != 1 {
		t.Fatal("corrupt cached file reused or overwritten")
	}
	for _, tc := range []struct {
		name  string
		setup func(string) error
	}{
		{"symlink", func(path string) error { return os.Symlink("/dev/null", path) }},
		{"fifo", func(path string) error { return unix.Mkfifo(path, 0600) }},
		{"hardlink", func(path string) error {
			p := path + ".other"
			if e := os.WriteFile(p, data, 0600); e != nil {
				return e
			}
			return os.Link(p, path)
		}},
		{"unsafe mode", func(path string) error { return os.WriteFile(path, data, 0644) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := privateCheckpointFixtureDir(t)
			if e := tc.setup(filepath.Join(dir, name)); e != nil {
				t.Fatal(e)
			}
			if _, e := stage(client, dir, "bin/panel"); e == nil || calls.Load() != 1 {
				t.Fatal("unsafe stage reused or overwritten")
			}
		})
	}
	for _, tc := range []struct {
		name, body string
		size       int64
	}{
		{"wrong digest", strings.Repeat("x", len(data)), b.Size},
		{"oversized stream", string(data) + "x", -1},
		{"truncated length", string(data[:len(data)-1]), -1},
		{"wrong declared length", string(data), b.Size + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := privateCheckpointFixtureDir(t)
			client := releaseMetadataClient(indexRoundTripper(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, ContentLength: tc.size, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body)), Request: r}, nil
			}))
			if _, e := stage(client, dir, "bin/panel"); e == nil {
				t.Fatal("bad artifact accepted")
			}
			if files, _ := os.ReadDir(dir); len(files) != 0 {
				t.Fatal("partial output left visible")
			}
		})
	}
	t.Run("concurrent filename cannot be overwritten", func(t *testing.T) {
		dir := privateCheckpointFixtureDir(t)
		client := releaseMetadataClient(indexRoundTripper(func(r *http.Request) (*http.Response, error) {
			if e := os.WriteFile(filepath.Join(dir, name), []byte("other writer"), 0600); e != nil {
				t.Fatal(e)
			}
			return &http.Response{StatusCode: 200, ContentLength: b.Size, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(data)), Request: r}, nil
		}))
		if _, e := stage(client, dir, "bin/panel"); e == nil {
			t.Fatal("concurrent target overwritten")
		}
		raw, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil || string(raw) != "other writer" {
			t.Fatal(raw, e)
		}
		if files, _ := os.ReadDir(dir); len(files) != 1 {
			t.Fatal("partial temp left visible")
		}
	})
}
