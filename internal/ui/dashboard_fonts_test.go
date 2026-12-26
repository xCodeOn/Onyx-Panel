// SPDX-License-Identifier: MIT
package ui

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func stageDashboardFontFixture(t testing.TB) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, strings.TrimPrefix(DashboardFontDirectory, "/"))
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for _, p := range dashboardFontPins {
		b, e := os.ReadFile(filepath.Join("..", "..", "font-component", p.name))
		if e != nil {
			t.Fatalf("verified font-component fixture required; see docs/FONT-PROVENANCE.md: %v", e)
		}
		if e = os.WriteFile(filepath.Join(dir, p.name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return root
}

func newFixtureRenderer(t testing.TB, path, version string) (*Renderer, error) {
	t.Helper()
	return NewForRoot(path, version, stageDashboardFontFixture(t))
}

func TestDashboardFontExternalBytesAndETags(t *testing.T) {
	root := stageDashboardFontFixture(t)
	fonts, e := LoadDashboardFonts(root)
	if e != nil {
		t.Fatal(e)
	}
	for _, prefix := range []string{"/one", "/another/prefix"} {
		r, e := NewWithDashboardFonts(prefix, "4.0.0-test", fonts)
		if e != nil {
			t.Fatal(e)
		}
		for _, p := range dashboardFontPins {
			if _, e := files.ReadFile("assets/fonts/" + p.name); e == nil {
				t.Fatal("external font embedded")
			}
			if _, e := loadAsset("fonts/" + p.name); e == nil {
				t.Fatal("unapproved embedded fallback")
			}
			url := prefix + "/__font/" + p.name
			w := httptest.NewRecorder()
			req := httptest.NewRequest("GET", url, nil)
			req.Header.Set("Accept-Encoding", "gzip")
			if !r.ServeAsset(w, req) || w.Code != 200 {
				t.Fatal("font route unavailable")
			}
			want := `"` + p.digest + `"`
			if fmt.Sprintf("%x", sha256.Sum256(w.Body.Bytes())) != p.digest || int64(w.Body.Len()) != p.size || w.Header().Get("ETag") != want || w.Header().Get("Content-Type") != "font/woff2" || w.Header().Get("Content-Encoding") != "" || w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
				t.Fatal("font representation changed")
			}
			req = httptest.NewRequest("GET", url, nil)
			req.Header.Set("If-None-Match", want)
			w = httptest.NewRecorder()
			r.ServeAsset(w, req)
			if w.Code != 304 || w.Body.Len() != 0 || w.Header().Get("ETag") != want {
				t.Fatal("immutable font cache changed")
			}
			req = httptest.NewRequest("HEAD", url, nil)
			w = httptest.NewRecorder()
			r.ServeAsset(w, req)
			if w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != fmt.Sprint(p.size) {
				t.Fatal("font HEAD changed")
			}
		}
		css := r.css.raw
		if !bytes.Contains(css, []byte(prefix+"/__font/dashboard-sans-normal.woff2")) || !bytes.Contains(css, []byte(prefix+"/__font/dashboard-sans-semibold.woff2")) {
			t.Fatal("font URL changed")
		}
	}
}

func TestDashboardFontsImmutableAndFailClosed(t *testing.T) {
	root := stageDashboardFontFixture(t)
	r, e := NewForRoot("/private", "4.0.0-test", root)
	if e != nil {
		t.Fatal(e)
	}
	p := dashboardFontPins[0]
	file := filepath.Join(root, strings.TrimPrefix(DashboardFontDirectory, "/"), p.name)
	if e = os.WriteFile(file, bytes.Repeat([]byte{7}, int(p.size)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = NewForRoot("/private", "4.0.0-test", root); e == nil {
		t.Fatal("corrupt component allowed")
	}
	w := httptest.NewRecorder()
	r.ServeAsset(w, httptest.NewRequest("GET", "/private/__font/"+p.name, nil))
	if w.Code != 200 || fmt.Sprintf("%x", sha256.Sum256(w.Body.Bytes())) != p.digest {
		t.Fatal("startup cache changed after mutation")
	}
	if e = os.Remove(file); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadDashboardFonts(root); e == nil {
		t.Fatal("missing component allowed")
	}
	if _, e = NewWithDashboardFonts("/private", "4.0.0-test", nil); e == nil {
		t.Fatal("nil provider accepted")
	}
	if _, e = NewForRoot("/private", "4.0.0-test", ""); e == nil {
		t.Fatal("implicit host root accepted")
	}
}

func TestDashboardFontRejectsUnsafeFilesystem(t *testing.T) {
	for _, kind := range []string{"file symlink", "hardlink", "writable file", "oversize", "fifo", "directory symlink", "writable directory"} {
		t.Run(kind, func(t *testing.T) {
			root := stageDashboardFontFixture(t)
			dir := filepath.Join(root, strings.TrimPrefix(DashboardFontDirectory, "/"))
			p := filepath.Join(dir, dashboardFontPins[0].name)
			switch kind {
			case "file symlink":
				temp := filepath.Join(root, "real-font")
				if e := os.Rename(p, temp); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(temp, p); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(p, filepath.Join(root, "hard-font")); e != nil {
					t.Fatal(e)
				}
			case "writable file":
				if e := os.Chmod(p, 0666); e != nil {
					t.Fatal(e)
				}
			case "oversize":
				if e := os.WriteFile(p, bytes.Repeat([]byte{0}, int(dashboardFontPins[0].size)+1), 0600); e != nil {
					t.Fatal(e)
				}
			case "fifo":
				if e := os.Remove(p); e != nil {
					t.Fatal(e)
				}
				if e := syscall.Mkfifo(p, 0600); e != nil {
					t.Fatal(e)
				}
			case "directory symlink":
				temp := filepath.Join(root, "fonts-other")
				if e := os.Rename(dir, temp); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(temp, dir); e != nil {
					t.Fatal(e)
				}
			case "writable directory":
				if e := os.Chmod(filepath.Dir(dir), 0777); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := LoadDashboardFonts(root); e == nil {
				t.Fatal("unsafe font component accepted")
			}
		})
	}
}
