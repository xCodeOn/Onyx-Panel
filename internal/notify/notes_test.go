package notify

import (
	"context"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestNoteDedupReadBound(t *testing.T) {
	n := NoteStore{Path: filepath.Join(t.TempDir(), "notes.json"), Version: "3.1.5"}
	ctx := context.Background()
	now := time.Now()
	if fresh, e := n.AddNote(ctx, "alert", "cert:today", []string{"cert"}, now); e != nil || !fresh {
		t.Fatal(fresh, e)
	}
	if e := store.UpdateObject(n.Path, func(d store.Document) error {
		v := store.Object(store.Array(d["items"])[0])
		v["read"] = true
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if fresh, e := n.AddNote(ctx, "alert", "cert:today", []string{"cert"}, now.Add(time.Hour)); e != nil || fresh {
		t.Fatal(fresh, e)
	}
	d, e := store.ReadObject(n.Path)
	if e != nil {
		t.Fatal(e)
	}
	v := store.Object(store.Array(d["items"])[0])
	if !store.Boolean(v["read"]) || store.Integer(v["created"]) != now.Unix() {
		t.Fatal(v)
	}
	for i := 0; i < 55; i++ {
		if _, e := n.AddNote(ctx, "limit", strconv.Itoa(i), []string{"limit"}, now); e != nil {
			t.Fatal(e)
		}
	}
	d, e = store.ReadObject(n.Path)
	if e != nil || len(store.Array(d["items"])) != 50 {
		t.Fatal(e)
	}
}
