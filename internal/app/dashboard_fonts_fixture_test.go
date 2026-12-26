// SPDX-License-Identifier: MIT
package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

func stageFixtureDashboardFonts(t *testing.T, root string) {
	t.Helper()
	dir := filepath.Join(root, strings.TrimPrefix(ui.DashboardFontDirectory, "/"))
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"dashboard-sans-normal.woff2", "dashboard-sans-semibold.woff2"} {
		b, e := os.ReadFile(filepath.Join("..", "..", "font-component", name))
		if e != nil {
			t.Fatalf("verified font-component fixture required; see docs/FONT-PROVENANCE.md: %v", e)
		}
		p := filepath.Join(dir, name)
		f, e := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(b); e != nil {
			f.Close()
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := ui.LoadDashboardFonts(root); e != nil {
		t.Fatal(e)
	}
}

func TestApplicationAndCandidateRequireExactDashboardFonts(t *testing.T) {
	a, p, _, _ := fixture(t)
	if e := ValidateCandidate(a.cfg); e != nil {
		t.Fatal("valid staged candidate", e)
	}
	font := filepath.Join(a.cfg.Root, strings.TrimPrefix(ui.DashboardFontDirectory, "/"), "dashboard-sans-semibold.woff2")
	original, e := os.ReadFile(font)
	if e != nil {
		t.Fatal(e)
	}
	state, e := os.ReadFile(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(font); e != nil {
		t.Fatal(e)
	}
	if _, e = New(a.cfg); e == nil {
		t.Fatal("application accepted missing font")
	}
	if e = ValidateCandidate(a.cfg); e == nil {
		t.Fatal("candidate accepted missing font")
	}
	if e = os.WriteFile(font, make([]byte, len(original)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = New(a.cfg); e == nil {
		t.Fatal("application accepted corrupt font")
	}
	if e = ValidateCandidate(a.cfg); e == nil {
		t.Fatal("candidate accepted corrupt font")
	}
	after, e := os.ReadFile(p.Data)
	if e != nil || string(after) != string(state) {
		t.Fatal("startup changed administrator state")
	}
}
