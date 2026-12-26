package metrics

import (
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"testing"
	"time"
)

func TestNativeCounterParsersAndReset(t *testing.T) {
	id := "0123456789abcdef"
	users := []any{store.Document{"id": id, "protocol": "vless", "enabled": true}, store.Document{"id": "awg-id", "protocol": "awg20", "public_key": "peer"}}
	n, e := ParseNFTCounters([]byte(`{"nftables":[{"rule":{"comment":"onyx:primary:up","expr":[{"counter":{"bytes":9007199254740993}}]}},{"rule":{"comment":"unrelated","expr":[{"counter":{"bytes":999}}]}}]}`))
	if e != nil || n["primary"].Up == nil || *n["primary"].Up != 9007199254740993 {
		t.Fatal(n, e)
	}
	x, e := ParseXrayCounters([]byte(`notice
{"stat":[{"name":"user>>>panel:0123456789abcdef>>>traffic>>>uplink","value":"120"},{"name":"user>>>panel:0123456789abcdef>>>traffic>>>downlink","value":50}]}`))
	if e != nil || *x[id].Up != 120 || *x[id].Down != 50 {
		t.Fatal(x, e)
	}
	a, e := ParseAWGCounters([]byte("wg\tpeer\tpsk\tendpoint\tallowed\t0\t67\t89\t0\n"), users)
	if e != nil || *a["awg-id"].Up != 67 || *a["awg-id"].Down != 89 {
		t.Fatal(a, e)
	}
	v := x[id]
	v.Generation = "start-1"
	x[id] = v
	state := store.Document{id: store.Document{"up": int64(100), "raw_up": int64(100), "down": int64(40), "raw_down": int64(40), "future": "retained"}}
	now := time.Unix(1000, 0)
	if e := MergeCounters(state, users, x, map[string]bool{id: true}, now); e != nil {
		t.Fatal(e)
	}
	m := store.Object(state[id])
	if store.Integer(m["up"]) != 120 || store.Integer(m["down"]) != 50 || m["future"] != "retained" {
		t.Fatal(m)
	}
	raw := int64(200)
	x[id] = CounterSample{Up: &raw, Generation: "start-2"}
	if e := MergeCounters(state, users, x, nil, now.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if store.Integer(m["up"]) != 320 || store.Integer(m["raw_down"]) != 50 || store.Integer(m["down"]) != 50 {
		t.Fatal("generation or missing direction", m)
	}
	if e := MergeCounters(state, users, nil, nil, now.Add(2*time.Second)); e != nil || store.Integer(m["raw_up"]) != 200 || store.Integer(m["up"]) != 320 {
		t.Fatal("missing sample lost baseline", m)
	}
}
