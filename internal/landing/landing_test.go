package landing

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type baselineGolden struct {
	Version     string
	StandardSHA string `json:"standard_sha256"`
	Cases       []struct {
		Name, Source, Preview string
		Expected              Publication
	}
}

func TestBaseline(t *testing.T) {
	raw, e := os.ReadFile("testdata/baseline.json")
	if e != nil {
		t.Fatal(e)
	}
	var fixture baselineGolden
	if e = json.Unmarshal(raw, &fixture); e != nil {
		t.Fatal(e)
	}
	if fixture.Version != "3.1.5" || len(fixture.Cases) != 8 {
		t.Fatal("baseline identity")
	}
	sum := sha256.Sum256([]byte(StandardHTML()))
	if fmt.Sprintf("%x", sum) != fixture.StandardSHA {
		t.Fatal("standard source changed")
	}
	for _, c := range fixture.Cases {
		t.Run(c.Name, func(t *testing.T) {
			p, e := Externalize(c.Source)
			if e != nil {
				t.Fatal(e)
			}
			if p != c.Expected {
				t.Errorf("transform differs: names got %s %s want %s %s", p.CSSName, p.JSName, c.Expected.CSSName, c.Expected.JSName)
				if p.HTML != c.Expected.HTML {
					t.Errorf("HTML differs")
				}
				if p.CSS != c.Expected.CSS {
					t.Errorf("CSS differs")
				}
				if p.JS != c.Expected.JS {
					t.Errorf("JS differs")
				}
			}
			v, e := PreviewDocument(c.Source)
			if e != nil || v != c.Preview {
				t.Fatal("preview differs")
			}
		})
	}
}
func expectFile(t *testing.T, p string, body string, perm os.FileMode) {
	t.Helper()
	raw, e := os.ReadFile(p)
	if e != nil || string(raw) != body {
		t.Fatalf("%s content mismatch %v", filepath.Base(p), e)
	}
	info, e := os.Stat(p)
	if e != nil || info.Mode().Perm() != perm {
		t.Fatalf("%s permission mismatch", filepath.Base(p))
	}
}
func absent(t *testing.T, p string) {
	t.Helper()
	if _, e := os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
		t.Fatalf("expected absent %s", filepath.Base(p))
	}
}
func TestPublishRollback(t *testing.T) {
	tmp := t.TempDir()
	state, pub := filepath.Join(tmp, "state"), filepath.Join(tmp, "public")
	ctx := context.Background()
	var calls []Publication
	reject := false
	editor, e := New(Config{StateDir: state, PublicDir: pub, VerifyPublicHeaders: fixturePublicHeaders, Activate: func(_ context.Context, p Publication) error {
		calls = append(calls, p)
		if p.Exists {
			expectFile(t, filepath.Join(pub, "index.html"), p.HTML, 0640)
			if p.CSSName != "" {
				expectFile(t, filepath.Join(pub, p.CSSName), p.CSS, 0640)
			}
			if p.JSName != "" {
				expectFile(t, filepath.Join(pub, p.JSName), p.JS, 0640)
			}
		}
		if reject && strings.Contains(p.HTML, "Reject") {
			return errors.New("mock service failed")
		}
		return nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	original := "<style>body{color:red}</style><script>let n=1</script><p>First</p>"
	p, e := editor.PublishHTML(ctx, original)
	if e != nil {
		t.Fatal(e)
	}
	expectFile(t, filepath.Join(state, "site-source.html"), original, 0600)
	absent(t, filepath.Join(state, "site-draft.html"))
	absent(t, filepath.Join(state, "landing-journal.json"))
	if got, e := editor.Read(); e != nil || got != original {
		t.Fatal("source lost")
	}
	updated := "<style>body{color:blue}</style><script>let n=2</script><p>Reject</p>"
	reject = true
	if _, e = editor.PublishHTML(ctx, updated); e == nil {
		t.Fatal("failed activation committed")
	}
	expectFile(t, filepath.Join(pub, "index.html"), p.HTML, 0640)
	expectFile(t, filepath.Join(state, "site-source.html"), original, 0600)
	expectFile(t, filepath.Join(state, "site-draft.html"), updated, 0600)
	absent(t, filepath.Join(state, "landing-journal.json"))
	if len(calls) != 3 || calls[2].HTML != p.HTML {
		t.Fatal("previous service not reactivated")
	}
	reject = false
	next, e := editor.PublishHTML(ctx, updated)
	if e != nil {
		t.Fatal(e)
	}
	if next.CSSName == p.CSSName || next.JSName == p.JSName {
		t.Fatal("immutable names not updated")
	}
	expectFile(t, filepath.Join(pub, p.CSSName), p.CSS, 0640)
	expectFile(t, filepath.Join(pub, p.JSName), p.JS, 0640)
	expectFile(t, filepath.Join(state, "site-source.html"), updated, 0600)
	absent(t, filepath.Join(state, "site-draft.html"))
	if e = editor.SaveDraft("pending"); e != nil {
		t.Fatal(e)
	}
	got, exists, e := editor.Draft()
	if e != nil || !exists || got != "pending" {
		t.Fatal("draft lost")
	}
	if _, e = editor.ApplyPreset(ctx, Preset{ID: "standard", HTML: "tampered"}); e != nil {
		t.Fatal(e)
	}
	expectFile(t, filepath.Join(state, "site-source.html"), StandardHTML(), 0600)
	absent(t, filepath.Join(state, "site-draft.html"))
}
func TestFailClosedAndRecovery(t *testing.T) {
	tmp := t.TempDir()
	state, pub := filepath.Join(tmp, "private"), filepath.Join(tmp, "public")
	editor, e := New(Config{StateDir: state, PublicDir: pub})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = editor.PublishHTML(context.Background(), "<p>new</p>"); e == nil {
		t.Fatal("nil service validator accepted")
	}
	absent(t, filepath.Join(pub, "index.html"))
	expectFile(t, filepath.Join(state, "site-draft.html"), "<p>new</p>", 0600)
	fail := false
	calls := 0
	editor, e = New(Config{StateDir: state, PublicDir: pub, VerifyPublicHeaders: fixturePublicHeaders, Activate: func(_ context.Context, p Publication) error {
		calls++
		if fail {
			return errors.New("mock no service")
		}
		return nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	p, e := editor.Publish(context.Background(), "<p>old</p>")
	if e != nil {
		t.Fatal(e)
	}
	fail = true
	if _, e = editor.Publish(context.Background(), "<p>new</p>"); e == nil {
		t.Fatal("mock failure ignored")
	}
	if _, e = os.Stat(filepath.Join(state, "landing-journal.json")); e != nil {
		t.Fatal("recovery journal lost")
	}
	if _, e = editor.Read(); e == nil {
		t.Fatal("read while pending recovery")
	}
	fail = false
	if e = editor.Recover(context.Background()); e != nil {
		t.Fatal(e)
	}
	expectFile(t, filepath.Join(pub, "index.html"), p.HTML, 0640)
	expectFile(t, filepath.Join(state, "site-source.html"), "<p>old</p>", 0600)
	absent(t, filepath.Join(state, "landing-journal.json"))
	if calls != 4 {
		t.Fatalf("unexpected activation calls %d", calls)
	}
}
func TestNoPrivateExposureAndImmutableCollision(t *testing.T) {
	tmp := t.TempDir()
	state, pub := filepath.Join(tmp, "state"), filepath.Join(tmp, "public")
	if e := os.MkdirAll(state, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(state, pub); e != nil {
		t.Fatal(e)
	}
	if _, e := New(Config{StateDir: state, PublicDir: pub}); e == nil {
		t.Fatal("public symlink exposes private state")
	}
	if e := os.Remove(pub); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(pub, 0750); e != nil {
		t.Fatal(e)
	}
	editor, e := New(Config{StateDir: state, PublicDir: pub, VerifyPublicHeaders: fixturePublicHeaders, Activate: func(context.Context, Publication) error { t.Fatal("unexpected activation"); return nil }})
	if e != nil {
		t.Fatal(e)
	}
	source := "<style>p{color:red}</style><p>x</p>"
	p, _ := Externalize(source)
	asset := filepath.Join(pub, p.CSSName)
	if e = os.WriteFile(asset, []byte("corrupt"), 0640); e != nil {
		t.Fatal(e)
	}
	if _, e = editor.Publish(context.Background(), source); e == nil {
		t.Fatal("immutable conflict overwritten")
	}
	expectFile(t, asset, "corrupt", 0640)
	absent(t, filepath.Join(pub, "index.html"))
	private := filepath.Join(state, "site-draft.html")
	if e = os.Symlink(asset, private); e != nil {
		t.Fatal(e)
	}
	if e = editor.SaveDraft("<p>x</p>"); e == nil {
		t.Fatal("symlink draft written")
	}
	expectFile(t, asset, "corrupt", 0640)
}
func TestHTMLLimitsAndPolicy(t *testing.T) {
	if _, e := Externalize("  "); e == nil {
		t.Fatal("empty accepted")
	}
	if _, e := PreviewDocument(strings.Repeat("Я", MaxHTMLBytes/2+1)); e == nil {
		t.Fatal("UTF-8 bound bypass")
	}
	if strings.Contains(PublicCSP, "unsafe-inline") || PreviewSandbox != "allow-scripts" || !strings.Contains(PreviewCSP, "connect-src 'none'") || !strings.Contains(PreviewCSP, "frame-src 'none'") {
		t.Fatal("unsafe CSP")
	}
	p, e := Externalize("<style>p{x:y}</style><link href='/panel-site-aaaaaaaaaaaa.css'><script src='/panel-site-bbbbbbbbbbbb.js'></script>")
	if e != nil || strings.Contains(p.HTML, "aaaaaaaaaaaa") || strings.Contains(p.HTML, "bbbbbbbbbbbb") {
		t.Fatal("stale asset retained")
	}
}

func TestOpaqueDataScriptsAndComments(t *testing.T) {
	opaque := `<script type="application/ld+json">{"text":"<style>not CSS</style>","asset":"/panel-site.css","style":" style='bad'"}</script>`
	comment := `<!-- <style>bad CSS</style><script src="/panel-site.js"></script> -->`
	input := opaque + comment + `<p data-text=" style='not CSS'" style="color:red">hello</p>`
	p, e := Externalize(input)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(p.HTML, opaque) || !strings.Contains(p.HTML, comment) || !strings.Contains(p.HTML, `data-text=" style='not CSS'"`) {
		t.Fatal("opaque source changed")
	}
	if strings.Contains(p.CSS, "not CSS") || strings.Contains(p.CSS, "bad CSS") || !strings.Contains(p.CSS, "color:red") {
		t.Fatal("non-style extracted")
	}
}
func TestLegacyHydrationAndDraftSeparation(t *testing.T) {
	tmp := t.TempDir()
	state, pub := filepath.Join(tmp, "state"), filepath.Join(tmp, "public")
	if e := os.MkdirAll(pub, 0750); e != nil {
		t.Fatal(e)
	}
	index := `<!doctype html><link rel="stylesheet" href="/panel-site.css"><script src="/panel-site.js"></script><p>old</p>`
	for name, body := range map[string]string{"index.html": index, "panel-site.css": "p{color:red}", "panel-site.js": "let x=1"} {
		if e := os.WriteFile(filepath.Join(pub, name), []byte(body), 0640); e != nil {
			t.Fatal(e)
		}
	}
	editor, e := New(Config{StateDir: state, PublicDir: pub})
	if e != nil {
		t.Fatal(e)
	}
	got, e := editor.Read()
	if e != nil || !strings.Contains(got, "<style>\np{color:red}\n</style>") || !strings.Contains(got, "<script>\nlet x=1\n</script>") {
		t.Fatal("legacy hydration failed", e, got)
	}
	if e = editor.SaveDraft("<p>draft</p>"); e != nil {
		t.Fatal(e)
	}
	expectFile(t, filepath.Join(pub, "index.html"), index, 0640)
	if e = editor.ClearDraft(); e != nil {
		t.Fatal(e)
	}
	absent(t, filepath.Join(state, "site-draft.html"))
}

func fixturePublicHeaders(context.Context) (http.Header, error) {
	h := http.Header{}
	h.Set("Content-Security-Policy", PublicCSP)
	return h, nil
}
