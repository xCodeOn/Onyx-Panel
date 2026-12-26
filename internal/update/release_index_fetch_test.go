package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type indexRoundTripper func(*http.Request) (*http.Response, error)

func (f indexRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReleaseIndexFetchLocalTLS(t *testing.T) {
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	b := indexBlob([]byte("binary"))
	m := Manifest{Format: ManifestFormat, Version: "4.0.1", Sequence: 2, Files: []Artifact{{Path: "bin/panel", SHA256: b.SHA256, Size: b.Size, Mode: 0755}}}
	sm, e := Sign(m, priv)
	if e != nil {
		t.Fatal(e)
	}
	q, qs := []byte("synthetic receipt only"), bytes.Repeat([]byte{9}, 64)
	now := time.Unix(1800000000, 0)
	index := ReleaseIndex{Format: 1, Channel: "stable", OS: "linux", Architecture: "amd64", Generation: 3, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 600,
		Release: ReleaseIdentity{m.Version, m.Sequence, indexBlob(sm.Manifest).SHA256}, Manifest: indexBlob(sm.Manifest), ManifestSignature: indexBlob(sm.Signature), Qualification: indexBlob(q), QualificationSignature: indexBlob(qs)}
	si, e := SignReleaseIndex(index, priv)
	if e != nil {
		t.Fatal(e)
	}
	v, e := si.Verify(pub, now, IndexCheckpoint{})
	if e != nil {
		t.Fatal(e)
	}
	refs, _ := v.MetadataAssets()
	const redirect = "https://release-assets.githubusercontent.com/github-production-release-asset-2e65be/42/2aa9-43ff?sig=private-test-signed-query"
	var calls atomic.Int32
	mock := map[string][]byte{releaseIndexCatalogSIG: si.Signature}
	for n, r := range refs {
		mock[r.URL] = [][]byte{sm.Manifest, sm.Signature, q, qs}[n]
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		origin := r.Header.Get("X-Fixture-Original-URL")
		if r.Method != "GET" || r.Header.Get("Cache-Control") != "no-cache, no-store" || r.Header.Get("Accept-Encoding") != "identity" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" {
			t.Error("wrong request policy")
			http.Error(w, "bad", 400)
			return
		}
		switch origin {
		case releaseIndexCatalogJSON:
			w.Header().Set("Location", redirect)
			w.WriteHeader(http.StatusFound)
		case redirect:
			w.Write(si.Index)
		default:
			if raw, ok := mock[origin]; ok {
				w.Write(raw)
			} else {
				http.NotFound(w, r)
			}
		}
	}))
	defer server.Close()
	fixtureURL, _ := url.Parse(server.URL)
	tr := indexRoundTripper(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.Header.Set("X-Fixture-Original-URL", r.URL.String())
		clone.URL = fixtureURL
		clone.Host = fixtureURL.Host
		return server.Client().Transport.RoundTrip(clone)
	})
	c := releaseMetadataClient(tr)
	raw, e := fetchSignedReleaseIndex(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	verified, e := raw.Verify(pub, now, IndexCheckpoint{})
	if e != nil {
		t.Fatal(e)
	}
	got, e := fetchIndexedMetadata(context.Background(), c, verified, pub)
	if e != nil || got.Manifest.Sequence != 2 || len(got.Artifacts) != 1 || !bytes.Equal(got.Qualification, q) || calls.Load() != 7 {
		t.Fatal(got, e, calls.Load())
	}
}

func TestReleaseIndexFetchRefuses(t *testing.T) {
	const permitted = "https://release-assets.githubusercontent.com/github-production-release-asset-2e65be/42/2aa9-43ff?sig=synthetic-secret"
	for _, tc := range []struct{ name, location string }{
		{"HTTP downgrade", strings.Replace(permitted, "https:", "http:", 1)},
		{"foreign", strings.Replace(permitted, "release-assets.githubusercontent.com", "evil.example", 1)},
		{"port", strings.Replace(permitted, "release-assets.githubusercontent.com", "release-assets.githubusercontent.com:443", 1)},
		{"userinfo", strings.Replace(permitted, "release-assets.githubusercontent.com", "leak@release-assets.githubusercontent.com", 1)},
		{"unexpected path", "https://release-assets.githubusercontent.com/other?sig=synthetic-secret"},
		{"missing query", strings.Split(permitted, "?")[0]},
		{"encoded path", strings.Replace(permitted, "github-production", "github%2dproduction", 1)},
		{"second redirect", permitted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			tr := indexRoundTripper(func(r *http.Request) (*http.Response, error) {
				calls++
				location := tc.location
				return &http.Response{StatusCode: 302, Header: http.Header{"Location": {location}}, Body: io.NopCloser(strings.NewReader("")), ContentLength: 0, Request: r}, nil
			})
			_, e := fetchSignedReleaseIndex(context.Background(), releaseMetadataClient(tr))
			if e == nil || strings.Contains(e.Error(), "synthetic-secret") || (tc.name != "second redirect" && calls != 1) || (tc.name == "second redirect" && calls != 2) {
				t.Fatal(e, calls)
			}
		})
	}
	for _, tc := range []struct {
		name, body, encoding string
		code                 int
		length               int64
		uncompressed         bool
	}{
		{"wrong status", "abc", "", 404, 3, false},
		{"compressed", "abc", "gzip", 200, 3, false},
		{"decoded by transport", "abc", "", 200, 3, true},
		{"too large header", "abc", "", 200, maxReleaseIndexBytes + 1, false},
		{"too large stream", strings.Repeat("x", maxReleaseIndexBytes+1), "", 200, -1, false},
		{"truncated", "abc", "", 200, 4, false},
		{"empty", "", "", 200, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := releaseMetadataClient(indexRoundTripper(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tc.code, Status: fmt.Sprint(tc.code), Header: http.Header{"Content-Encoding": {tc.encoding}}, Body: io.NopCloser(strings.NewReader(tc.body)), ContentLength: tc.length, Uncompressed: tc.uncompressed, Request: r}, nil
			}))
			if _, e := fetchSignedReleaseIndex(context.Background(), c); e == nil {
				t.Fatal("unsafe metadata accepted")
			}
		})
	}
	c := releaseMetadataClient(indexRoundTripper(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("secret presigned query unavailable")
	}))
	if _, e := fetchSignedReleaseIndex(context.Background(), c); e == nil || strings.Contains(e.Error(), "secret") {
		t.Fatal("transport error leaked", e)
	}
	if _, e := fetchIndexedMetadata(context.Background(), c, VerifiedReleaseIndex{}, make([]byte, 32)); e == nil {
		t.Fatal("unverified metadata passed")
	}
}
