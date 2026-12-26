package warp

import (
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"path/filepath"
	"testing"
	"time"
)

func TestImportAndRouting(t *testing.T) {
	private, pub, e := Keypair()
	if e != nil || !validKey(private) || !validKey(pub) {
		t.Fatal(e)
	}
	prev := store.Document{"users": []any{"a"}, "future": "kept"}
	d, e := Import(prev, "[Interface]\nPrivateKey = "+private+"\nAddress = 172.16.0.2/32, fd00::1/128\n[Peer]\nPublicKey = "+pub+"\nEndpoint = example.net:2408\n")
	if e != nil || d["future"] != "kept" || d["address"] != "172.16.0.2" {
		t.Fatal(d, e)
	}
	out, rules, e := Additions(d, []string{"a", "a", "b"})
	if e != nil || len(out) != 1 || len(rules) != 1 || len(rules[0]["user"].([]string)) != 2 {
		t.Fatal(out, rules, e)
	}
	if _, e = Import(prev, "[Interface]\nPrivateKey = "+private+"\n[Peer]\nEndpoint = example.net:65536"); e == nil {
		t.Fatal("invalid endpoint")
	}
	if _, e = Normalize(store.Document{"private_key": "bad"}); e == nil {
		t.Fatal("invalid key")
	}
}
func TestRegistrationAndState(t *testing.T) {
	private, _, _ := Keypair()
	now := time.Now()
	payload := store.Document{"config": store.Document{"client_id": "AQID", "interface": store.Document{"addresses": store.Document{"v4": "172.16.0.3/32"}}, "peers": []any{store.Document{"endpoint": store.Document{"v4": "192.0.2.1:0", "ports": []any{2408}}}}}}
	d, e := Registration(store.Document{"users": []any{"x"}}, payload, private, now)
	if e != nil || d["endpoint"] != "192.0.2.1:2408" || len(store.Array(d["reserved"])) != 3 {
		t.Fatal(d, e)
	}
	p := filepath.Join(t.TempDir(), "warp.json")
	if e = store.AtomicJSON(p, d); e != nil {
		t.Fatal(e)
	}
	ids, e := SetUsers(p, []string{"x", "y"}, true)
	if e != nil || len(ids) != 2 {
		t.Fatal(ids, e)
	}
	ids, e = SetUsers(p, []string{"x"}, false)
	if e != nil || len(ids) != 1 || ids[0] != "y" {
		t.Fatal(ids, e)
	}
	if e = RecordCheck(p, Check{OK: true, ExitIP: "192.0.2.2"}, now); e != nil {
		t.Fatal(e)
	}
	loaded, e := Load(p)
	if e != nil || !HasUsers(loaded, []string{"y"}) || loaded["exit_ip"] != "192.0.2.2" {
		t.Fatal(loaded, e)
	}
}
