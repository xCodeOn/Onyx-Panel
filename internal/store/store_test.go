package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestAtomicUnknownPrecision(t *testing.T) {
	p := Under(t.TempDir()).Data
	if err := AtomicJSON(p, Document{"unknown": Document{"counter": json.Number("9007199254740993")}, "name": "Иван"}); err != nil {
		t.Fatal(err)
	}
	if err := UpdateObject(p, func(d Document) error { d["new"] = true; return nil }); err != nil {
		t.Fatal(err)
	}
	d, err := ReadObject(p)
	if err != nil {
		t.Fatal(err)
	}
	if Object(d["unknown"])["counter"] != json.Number("9007199254740993") || d["name"] != "Иван" || d["new"] != true {
		t.Fatal(d)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0600 {
		t.Fatal(st.Mode())
	}
}
func TestConcurrentTransactions(t *testing.T) {
	p := Under(t.TempDir()).Data
	if e := AtomicJSON(p, Document{}); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if e := UpdateObject(p, func(d Document) error { d["n"] = Integer(d["n"]) + 1; return nil }); e != nil {
					t.Error(e)
					return
				}
			}
		}()
	}
	wg.Wait()
	d, e := ReadObject(p)
	if e != nil || Integer(d["n"]) != 640 {
		t.Fatalf("%v %v", d, e)
	}
	files, e := filepath.Glob(filepath.Join(filepath.Dir(p), ".*.tmp"))
	if e != nil || len(files) != 0 {
		t.Fatal(files, e)
	}
}
func TestFailClosed(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.json")
	if e := os.WriteFile(p, []byte(`{"a":1}{"b":2}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e := UpdateObject(p, func(d Document) error { t.Fatal("called on malformed document"); return nil }); e == nil {
		t.Fatal("accepted corrupt")
	}
	b, _ := os.ReadFile(p)
	if string(b) != `{"a":1}{"b":2}` {
		t.Fatal("modified original")
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(p, link); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadObject(link); e == nil {
		t.Fatal("accepted symlink")
	}
	if e := AtomicJSON(link, Document{}); e == nil {
		t.Fatal("replaced symlink")
	}
	absent := filepath.Join(dir, "missing")
	if _, e := ReadObject(absent); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
}
func TestMutationFailure(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	sentinel := errors.New("cancel")
	if e := AtomicJSON(p, Document{"a": 1}); e != nil {
		t.Fatal(e)
	}
	if e := UpdateObject(p, func(d Document) error { d["a"] = 2; return sentinel }); !errors.Is(e, sentinel) {
		t.Fatal(e)
	}
	d, e := ReadObject(p)
	if e != nil || Integer(d["a"]) != 1 {
		t.Fatal(d, e)
	}
}

func TestCacheIsolatedAndInvalidated(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	c := &Cache{}
	if e := AtomicJSON(p, Document{"nested": Document{"x": 1}}); e != nil {
		t.Fatal(e)
	}
	d, e := c.ReadObject(p)
	if e != nil {
		t.Fatal(e)
	}
	Object(d["nested"])["x"] = 99
	d, e = c.ReadObject(p)
	if e != nil || Integer(Object(d["nested"])["x"]) != 1 {
		t.Fatal(d, e)
	}
	if e := AtomicJSON(p, Document{"nested": Document{"x": 2}}); e != nil {
		t.Fatal(e)
	}
	d, e = c.ReadObject(p)
	if e != nil || Integer(Object(d["nested"])["x"]) != 2 {
		t.Fatal(d, e)
	}
}
