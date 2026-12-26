package migrate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
	"golang.org/x/sys/unix"
)

type acquisitionTransport func(*http.Request) (*http.Response, error)

func (f acquisitionTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func acquisitionFixture(t *testing.T) (update.SignedManifest, ed25519.PublicKey, []byte, []byte, ed25519.PublicKey, map[string]string) {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	qpub, qpriv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	m := update.Manifest{Format: update.ManifestFormat, Version: "4.0.0-test", Sequence: 1}
	q := ExternalAssetsQualification{Format: 1, Scope: ScopeProduction, Target: m.Version}
	direct := ApprovedDirectExternalURLs()
	bodies := map[string]string{}
	evidence := strings.Repeat("d", 64)
	for _, p := range BootstrapCoreAssets("") {
		if !strings.HasPrefix(p.BundlePath, "assets/") {
			continue
		}
		body := "synthetic direct input " + p.BundlePath
		sum := sha256.Sum256([]byte(body))
		a := update.Artifact{Path: p.BundlePath, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body)), Mode: 0755}
		if digest, size, ok := cleanSourceArtifactMetadata(p.BundlePath); ok {
			a.SHA256, a.Size = digest, size
		}
		m.Files = append(m.Files, a)
		o := ExternalArtifactOrigin{Path: a.Path, ArtifactSHA256: a.SHA256, Method: QualifiedSourceBuildDelivery, SourceEvidenceSHA256: evidence, NoticesSHA256: evidence, DistributionReviewSHA256: evidence, BuildRecipeSHA256: evidence}
		if u := direct[a.Path]; u != "" {
			o.Method = OfficialDirectDelivery
			o.OfficialURL = u
			o.BuildRecipeSHA256 = ""
			bodies[u] = body
		}
		q.Artifacts = append(q.Artifacts, o)
	}
	s, e := update.Sign(m, priv)
	if e != nil {
		t.Fatal(e)
	}
	_, q.ReleaseID, e = s.Verify(pub)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(q)
	if e != nil {
		t.Fatal(e)
	}
	return s, pub, raw, ed25519.Sign(qpriv, raw), qpub, bodies
}

func goodAcquisitionResponse(r *http.Request, body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Request: r}
}

func TestQualifiedDirectAcquisitionStagingAndReuse(t *testing.T) {
	s, pub, raw, sig, qpub, bodies := acquisitionFixture(t)
	stage := t.TempDir()
	if e := os.Chmod(stage, 0700); e != nil {
		t.Fatal(e)
	}
	calls := 0
	transport := acquisitionTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Fatal("unexpected request credentials")
		}
		body, ok := bodies[r.URL.String()]
		if !ok {
			t.Fatalf("unexpected publisher %s", r.URL.Hostname())
		}
		return goodAcquisitionResponse(r, body), nil
	})
	result, e := stageQualifiedDirect(context.Background(), stage, s, pub, raw, sig, qpub, transport)
	if e != nil || len(result.Downloaded) != len(bodies) || calls != len(bodies) {
		t.Fatalf("staging result %v %v %d", result, e, calls)
	}
	result, e = stageQualifiedDirect(context.Background(), stage, s, pub, raw, sig, qpub, transport)
	if e != nil || len(result.Reused) != len(bodies) || len(result.Downloaded) != 0 || calls != len(bodies) {
		t.Fatalf("reuse result %v %v %d", result, e, calls)
	}
	// An existing bad local copy is never silently overwritten or fetched.
	bad := filepath.Join(stage, result.Reused[0])
	if e = os.WriteFile(bad, []byte("changed"), 0755); e != nil {
		t.Fatal(e)
	}
	if _, e = stageQualifiedDirect(context.Background(), stage, s, pub, raw, sig, qpub, transport); e == nil {
		t.Fatal("modified cache accepted")
	}
	if calls != len(bodies) {
		t.Fatal("download attempted on bad local artifact")
	}
}

func TestQualifiedDirectAcquisitionRefusesBadAuthorityAndBytes(t *testing.T) {
	s, pub, raw, sig, qpub, bodies := acquisitionFixture(t)
	for _, kind := range []string{"signature", "same-key", "wrong-body", "length", "redirect", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			stage := t.TempDir()
			if e := os.Chmod(stage, 0700); e != nil {
				t.Fatal(e)
			}
			ss := append([]byte(nil), sig...)
			qp := qpub
			calls := 0
			if kind == "signature" {
				ss[0] ^= 1
			}
			if kind == "same-key" {
				qp = pub
			}
			if kind == "symlink" {
				if e := os.Symlink(t.TempDir(), filepath.Join(stage, "assets")); e != nil {
					t.Fatal(e)
				}
			}
			transport := acquisitionTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				body := bodies[r.URL.String()]
				if kind == "redirect" {
					return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"http://invalid.example/bad"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
				}
				response := goodAcquisitionResponse(r, body)
				if kind == "wrong-body" {
					response.Body = io.NopCloser(strings.NewReader(strings.Repeat("x", len(body))))
				}
				if kind == "length" {
					response.ContentLength++
				}
				return response, nil
			})
			if _, e := stageQualifiedDirect(context.Background(), stage, s, pub, raw, ss, qp, transport); e == nil {
				t.Fatal("bad acquisition accepted")
			}
			if (kind == "signature" || kind == "same-key" || kind == "symlink") && calls != 0 {
				t.Fatal("network before trusted admission")
			}
			if err := filepath.WalkDir(stage, func(_ string, d os.DirEntry, e error) error {
				if e != nil {
					return e
				}
				if d.Type().IsRegular() {
					t.Fatal("unverified file retained")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestQualifiedDirectAcquisitionAllowsExactGitHubCDN(t *testing.T) {
	s, pub, raw, sig, qpub, bodies := acquisitionFixture(t)
	stage := t.TempDir()
	if e := os.Chmod(stage, 0700); e != nil {
		t.Fatal(e)
	}
	redirected := ""
	calls := 0
	transport := acquisitionTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Hostname() == "release-assets.githubusercontent.com" {
			if redirected == "" {
				t.Fatal("unexpected CDN request")
			}
			return goodAcquisitionResponse(r, redirected), nil
		}
		body, ok := bodies[r.URL.String()]
		if !ok {
			t.Fatal("unexpected official route")
		}
		if strings.Contains(r.URL.Path, "caddyserver/caddy") {
			redirected = body
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": []string{"https://release-assets.githubusercontent.com/synthetic?fixture=1"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
		}
		return goodAcquisitionResponse(r, body), nil
	})
	report, e := stageQualifiedDirect(context.Background(), stage, s, pub, raw, sig, qpub, transport)
	if e != nil || len(report.Downloaded) != len(bodies) || calls != len(bodies)+1 {
		t.Fatalf("CDN staging failed: %v %v %d", report, e, calls)
	}
}

func firstDirectAcquisition(t *testing.T, raw []byte, bodies map[string]string) (string, string) {
	t.Helper()
	var q ExternalAssetsQualification
	if e := json.Unmarshal(raw, &q); e != nil {
		t.Fatal(e)
	}
	for _, a := range q.Artifacts {
		if a.Method == OfficialDirectDelivery {
			return a.Path, bodies[a.OfficialURL]
		}
	}
	t.Fatal("no direct input")
	return "", ""
}

func TestQualifiedDirectAcquisitionRejectsUnsafeStagingAncestors(t *testing.T) {
	s, pub, raw, sig, qpub, _ := acquisitionFixture(t)
	for _, kind := range []string{"symlink ancestor", "writable ancestor", "outside temp with spoofed TMPDIR"} {
		t.Run(kind, func(t *testing.T) {
			stage := "/etc/onyx-panel" // lexical refusal only: never touch this real path.
			if kind != "outside temp with spoofed TMPDIR" {
				real := t.TempDir()
				child := filepath.Join(real, "private")
				if e := os.Mkdir(child, 0700); e != nil {
					t.Fatal(e)
				}
				switch kind {
				case "symlink ancestor":
					link := filepath.Join(t.TempDir(), "link")
					if e := os.Symlink(real, link); e != nil {
						t.Fatal(e)
					}
					stage = filepath.Join(link, "private")
				case "writable ancestor":
					if e := os.Chmod(real, 0777); e != nil {
						t.Fatal(e)
					}
					stage = child
				}
			} else {
				t.Setenv("TMPDIR", "/")
			}
			calls := 0
			rt := acquisitionTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				t.Fatal("network before safe root admission")
				return nil, nil
			})
			if _, e := stageQualifiedDirect(context.Background(), stage, s, pub, raw, sig, qpub, rt); e == nil {
				t.Fatal("unsafe staging root accepted")
			}
			if calls != 0 {
				t.Fatal("unexpected network")
			}
		})
	}
}

func TestQualifiedDirectAcquisitionIgnoresSpoofedTMPDIRForRealTemp(t *testing.T) {
	stage := t.TempDir()
	if e := os.Chmod(stage, 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("TMPDIR", "/does-not-exist")
	s, pub, raw, sig, qpub, bodies := acquisitionFixture(t)
	calls := 0
	rt := acquisitionTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		return goodAcquisitionResponse(r, bodies[r.URL.String()]), nil
	})
	if report, e := stageQualifiedDirect(context.Background(), stage, s, pub, raw, sig, qpub, rt); e != nil || len(report.Downloaded) != len(bodies) || calls != len(bodies) {
		t.Fatal(report, e, calls)
	}
}

func TestQualifiedDirectAcquisitionRejectsUnsafeExistingTargets(t *testing.T) {
	s, pub, raw, sig, qpub, bodies := acquisitionFixture(t)
	path, body := firstDirectAcquisition(t, raw, bodies)
	for _, kind := range []string{"hardlink", "FIFO", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			stage := t.TempDir()
			if e := os.Chmod(stage, 0700); e != nil {
				t.Fatal(e)
			}
			target := filepath.Join(stage, path)
			if e := os.MkdirAll(filepath.Dir(target), 0700); e != nil {
				t.Fatal(e)
			}
			other := filepath.Join(stage, "other")
			switch kind {
			case "hardlink":
				if e := os.WriteFile(other, []byte(body), 0755); e != nil {
					t.Fatal(e)
				}
				if e := os.Link(other, target); e != nil {
					t.Fatal(e)
				}
			case "FIFO":
				if e := unix.Mkfifo(target, 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.WriteFile(other, []byte(body), 0755); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(other, target); e != nil {
					t.Fatal(e)
				}
			}
			calls := 0
			rt := acquisitionTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				t.Fatal("download on unsafe existing object")
				return nil, nil
			})
			if _, e := stageQualifiedDirect(context.Background(), stage, s, pub, raw, sig, qpub, rt); e == nil {
				t.Fatal("unsafe target accepted")
			}
			if calls != 0 {
				t.Fatal("unexpected network")
			}
			if _, e := os.Lstat(target); e != nil {
				t.Fatal("existing object removed", e)
			}
		})
	}
}

func TestQualifiedDirectAcquisitionNoReplaceOnConcurrentWriter(t *testing.T) {
	s, pub, raw, sig, qpub, bodies := acquisitionFixture(t)
	path, _ := firstDirectAcquisition(t, raw, bodies)
	stage := t.TempDir()
	if e := os.Chmod(stage, 0700); e != nil {
		t.Fatal(e)
	}
	target := filepath.Join(stage, path)
	const winner = "other writer must remain untouched"
	calls := 0
	rt := acquisitionTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			if e := os.WriteFile(target, []byte(winner), 0755); e != nil {
				t.Fatal(e)
			}
		}
		return goodAcquisitionResponse(r, bodies[r.URL.String()]), nil
	})
	if _, e := stageQualifiedDirect(context.Background(), stage, s, pub, raw, sig, qpub, rt); e == nil {
		t.Fatal("concurrent target overwritten")
	}
	if calls != 1 {
		t.Fatal("concurrent publication case did not reach transport", calls)
	}
	b, e := os.ReadFile(target)
	if e != nil || string(b) != winner {
		t.Fatal("concurrent writer content lost", e)
	}
	files, e := filepath.Glob(filepath.Join(filepath.Dir(target), ".onyx-acquire-*"))
	if e != nil || len(files) != 0 {
		t.Fatal("temporary download retained", files, e)
	}
}

func TestQualifiedDirectAcquisitionPinnedDirectoryRefusesReplacement(t *testing.T) {
	s, pub, raw, sig, qpub, bodies := acquisitionFixture(t)
	path, _ := firstDirectAcquisition(t, raw, bodies)
	stage, outside := t.TempDir(), t.TempDir()
	if e := os.Chmod(stage, 0700); e != nil {
		t.Fatal(e)
	}
	target := filepath.Join(stage, path)
	parent := filepath.Dir(target)
	moved := filepath.Join(stage, "original-private-directory")
	calls := 0
	rt := acquisitionTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			if e := os.Rename(parent, moved); e != nil {
				t.Fatal(e)
			}
			if e := os.Symlink(outside, parent); e != nil {
				t.Fatal(e)
			}
		}
		return goodAcquisitionResponse(r, bodies[r.URL.String()]), nil
	})
	if _, e := stageQualifiedDirect(context.Background(), stage, s, pub, raw, sig, qpub, rt); e == nil {
		t.Fatal("replaced staging parent considered successful")
	}
	if calls != 1 {
		t.Fatal("directory replacement case did not reach transport", calls)
	}
	entries, e := os.ReadDir(outside)
	if e != nil || len(entries) != 0 {
		t.Fatal("download escaped descriptor-bound directory", entries, e)
	}
}
