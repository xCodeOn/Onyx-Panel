package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func put(t *testing.T, root, n, v string) {
	t.Helper()
	p, e := destination(root, n)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, []byte(v), 0600); e != nil {
		t.Fatal(e)
	}
}
func fixture(t *testing.T) string {
	r := t.TempDir()
	put(t, r, "panel/data.json", `{"subscriptions":[{"devices":[{"revoked":false}]}],"token":"original","site":{"color":"red"},"unknown":7}`)
	put(t, r, "onyx-panel/users.json", `{"users":[{"id":"primary"},{"id":"a","name":"Alex"}],"subscriptions":[]}`)
	put(t, r, "panel/api.key", "old")
	return r
}
func TestRoundtripRollback(t *testing.T) {
	r := fixture(t)
	now := time.Now()
	blob, e := Build(r, "old.example", "3.1.5", now)
	if e != nil {
		t.Fatal(e)
	}
	a, e := Parse(blob)
	if e != nil {
		t.Fatal(e)
	}
	p := Preview(a, "new.example", nil, nil)
	if !store.Boolean(p["cross_domain"]) || store.Integer(store.Object(p["counts"])["devices"]) != 1 {
		t.Fatal(p)
	}
	a.Files["panel/data.json"] = []byte(`{"site":{"color":"blue"},"token":"incoming"}`)
	a.Files["panel/api.key"] = []byte("new")
	a.Files["panel/site-draft.html"] = []byte("draft")
	snapshot, e := Apply(r, "old.example", "3.1.5", a, now, func(RestorePlan) error { return errors.New("bad runtime config") })
	if e == nil || snapshot == "" {
		t.Fatal("expected rollback", e)
	}
	old, _ := os.ReadFile(filepath.Join(r, "var/lib/onyx-panel/api.key"))
	if string(old) != "old" {
		t.Fatal("rollback lost original")
	}
	if _, e = os.Stat(filepath.Join(r, "var/lib/onyx-panel/site-draft.html")); !os.IsNotExist(e) {
		t.Fatal("rollback left new file")
	}
	if _, e = Apply(r, "new.example", "3.1.5", a, now.Add(time.Second), nil); e != nil {
		t.Fatal(e)
	}
	d, e := store.ReadObject(filepath.Join(r, "var/lib/onyx-panel/data.json"))
	if e != nil || d["token"] != "original" || store.Object(d["site"])["color"] != "blue" {
		t.Fatal(d, e)
	}
}
func TestRejectArchive(t *testing.T) {
	for _, name := range []string{"../evil", "panel/../evil", "panel/unexpected.json", "onyx-panel/awg/../../evil", "/panel/data.json", "panel/data.json"} {
		t.Run(name, func(t *testing.T) {
			var b bytes.Buffer
			g := gzip.NewWriter(&b)
			w := tar.NewWriter(g)
			for _, n := range []string{"manifest.json", "panel/data.json", name} {
				v := "{}"
				if n == "manifest.json" {
					v = `{"app":"onyx-panel"}`
				}
				if e := w.WriteHeader(&tar.Header{Name: n, Size: int64(len(v)), Mode: 0600}); e != nil {
					t.Fatal(e)
				}
				w.Write([]byte(v))
			}
			w.Close()
			g.Close()
			if _, e := Parse(b.Bytes()); e == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	w := tar.NewWriter(g)
	w.WriteHeader(&tar.Header{Name: "panel/data.json", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	w.Close()
	g.Close()
	if _, e := Parse(b.Bytes()); e == nil {
		t.Fatal("symlink accepted")
	}
}
func TestRetentionAndDue(t *testing.T) {
	r := fixture(t)
	now := time.Date(2026, 1, 1, 4, 0, 0, 0, time.UTC)
	b, e := Build(r, "d", "v", now)
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(r, "backups")
	os.MkdirAll(dir, 0700)
	os.WriteFile(filepath.Join(dir, "other.tar.gz"), []byte("keep"), 0600)
	for i := 0; i < 5; i++ {
		if _, e = SaveLocal(dir, b, now.Add(time.Duration(i)*time.Second), 3); e != nil {
			t.Fatal(e)
		}
	}
	es, _ := os.ReadDir(dir)
	if len(es) != 4 {
		t.Fatal(es)
	}
	state := store.Document{"backups": store.Document{"mode": "telegram", "hour": 4, "cloud": store.Document{"yandex": store.Document{"enabled": true, "extra": 42}}}}
	if !Due(state, now) {
		t.Fatal("not due")
	}
	RecordResult(state, now, len(b), true, "ok", map[string]bool{"yandex": true})
	if Due(state, now) || len(Targets(state)) != 1 || store.Object(store.Object(store.Object(state["backups"])["cloud"])["yandex"])["extra"] != 42 {
		t.Fatal(state)
	}
}

type fake func(*http.Request) (*http.Response, error)

func (f fake) Do(r *http.Request) (*http.Response, error) { return f(r) }
func response(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}
}
func TestCloudConfigAndSafeURL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cloud.json")
	c := NewCloud(p)
	secret := "abc123456789012345678901"
	seen := 0
	c.HTTP = fake(func(r *http.Request) (*http.Response, error) {
		seen++
		if r.URL.Host != "cloud-api.yandex.net" {
			t.Fatal("unexpected target")
		}
		if r.Header.Get("Authorization") != "OAuth "+secret {
			t.Fatal("auth missing")
		}
		if strings.HasSuffix(r.URL.Path, "upload") {
			return response(200, `{"href":"https://evil.example/upload"}`), nil
		}
		return response(200, `{"user":{"login":"test"}}`), nil
	})
	if e := c.ConnectYandex(context.Background(), secret); e != nil {
		t.Fatal(e)
	}
	if !c.Status(context.Background(), "yandex").Connected {
		t.Fatal("not connected")
	}
	if e := c.Upload(context.Background(), "yandex", "onyx-backup-20260101-040000.tar.gz", []byte("x"), 7); e == nil {
		t.Fatal("unsafe URL accepted")
	}
	if seen != 4 {
		t.Fatal(seen)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0600 {
		t.Fatal(fi.Mode())
	}
	if e := c.Disconnect("yandex"); e != nil {
		t.Fatal(e)
	}
}
func TestLegacyArrayAndSymlink(t *testing.T) {
	r := fixture(t)
	put(t, r, "panel/custom-presets.json", `[{"id":"custom-a","name":"A"}]`)
	blob, e := Build(r, "d", "v", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	a, e := Parse(blob)
	if e != nil {
		t.Fatal(e)
	}
	outside := filepath.Join(t.TempDir(), "sentinel")
	os.WriteFile(outside, []byte("untouched"), 0600)
	p := filepath.Join(r, "var/lib/onyx-panel/api.key")
	os.Remove(p)
	os.Symlink(outside, p)
	if _, e = Apply(r, "d", "v", a, time.Now(), nil); e == nil {
		t.Fatal("symlink accepted")
	}
	b, _ := os.ReadFile(outside)
	if string(b) != "untouched" {
		t.Fatal("external file changed")
	}
}
func TestGoogleAndMailConnectUpload(t *testing.T) {
	c := NewCloud(filepath.Join(t.TempDir(), "cloud.json"))
	now := time.Now()
	c.Now = func() time.Time { return now }
	calls := map[string]int{}
	c.HTTP = fake(func(r *http.Request) (*http.Response, error) {
		key := r.Method + " " + r.URL.Host + r.URL.Path
		calls[key]++
		switch key {
		case "POST oauth2.googleapis.com/token":
			return response(200, `{"access_token":"access","refresh_token":"refresh"}`), nil
		case "GET www.googleapis.com/drive/v3/files":
			if strings.Contains(r.URL.Query().Get("q"), "mimeType") {
				return response(200, `{"files":[{"id":"folder1"}]}`), nil
			}
			return response(200, `{"files":[]}`), nil
		case "POST www.googleapis.com/upload/drive/v3/files":
			return response(200, `{}`), nil
		case "POST o2.mail.ru/token":
			return response(200, `{"access_token":"access","refresh_token":"refresh","expires_in":3600}`), nil
		case "POST cloud.mail.ru/api/v2/folder/add", "POST cloud.mail.ru/api/v2/file/add":
			return response(200, `{"status":200,"body":{}}`), nil
		case "GET dispatcher.cloud.mail.ru/u":
			return response(200, "https://upload.cloud.mail.ru/u"), nil
		case "PUT upload.cloud.mail.ru/u":
			return response(200, strings.Repeat("A", 40)), nil
		case "GET cloud.mail.ru/api/v2/folder/files":
			return response(200, `{"status":200,"body":{"list":[]}}`), nil
		default:
			t.Fatalf("unexpected %s", key)
			return nil, nil
		}
	})
	ctx := context.Background()
	if e := c.SaveGoogleClient("client", "secret"); e != nil {
		t.Fatal(e)
	}
	if s, e := c.GoogleOAuthURL("https://panel.example/cb", "session-state"); e != nil || !strings.Contains(s, "state=session-state") {
		t.Fatal(s, e)
	}
	if e := c.GoogleExchange(ctx, "https://panel.example/cb", "code"); e != nil {
		t.Fatal(e)
	}
	if e := c.Upload(ctx, "gdrive", "onyx-backup-20260101-040000.tar.gz", []byte("x"), 7); e != nil {
		t.Fatal(e)
	}
	if e := c.ConnectMail(ctx, "x@example.net", "pass"); e != nil {
		t.Fatal(e)
	}
	if e := c.Upload(ctx, "mailru", "onyx-backup-20260101-040000.tar.gz", []byte("x"), 7); e != nil {
		t.Fatal(e)
	}
	if calls["POST o2.mail.ru/token"] != 1 || calls["POST cloud.mail.ru/api/v2/file/add"] != 1 {
		t.Fatal(calls)
	}
}
