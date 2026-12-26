package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

func TestQualifiedRuntimeMetadataGate(t *testing.T) {
	for _, p := range []*migrate.RuntimePermit{nil, {}} {
		m, e := LoadQualifiedRuntimeMetadata(context.Background(), p, "invalid host")
		if !errors.Is(e, migrate.ErrProductionLocked) || m.Core.TUICBridgeKey != nil {
			t.Fatalf("gate %v", e)
		}
	}
}
func TestQualifiedRuntimeMetadataParsers(t *testing.T) {
	if got, e := parseRuntimeDigest([]byte(strings.Repeat("a", 64) + "\n")); e != nil || len(got) != 64 {
		t.Fatal(e)
	}
	for _, s := range []string{"0", strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		if _, e := parseRuntimeDigest([]byte(s)); e == nil {
			t.Fatal("bad digest accepted")
		}
	}
	if p, e := parseRuntimeBridgePort([]byte("10087\n")); e != nil || p != 10087 {
		t.Fatal(e)
	}
	for _, s := range []string{"+10087", "010087", "10086", "10120", "-1"} {
		if _, e := parseRuntimeBridgePort([]byte(s)); e == nil {
			t.Fatal("bad port accepted")
		}
	}
	for _, c := range []struct {
		raw           string
		valid, active bool
	}{
		{`{"inbounds":[]}`, true, false},
		{`{"inbounds":[{"tag":"tuic-bridge","listen":"127.0.0.1","port":10087,"protocol":"vless"}]}`, true, true},
		{`{"inbounds":[{"tag":"tuic-bridge","listen":"0.0.0.0","port":10087,"protocol":"vless"}]}`, false, false},
		{`{"inbounds":[{"tag":"another","port":10087}]}`, false, false},
		{`{"inbounds":[{"tag":"tuic-bridge","listen":"127.0.0.1","port":10088,"protocol":"vless"}]}`, false, false},
		{`{"inbounds":[]} {}`, false, false},
	} {
		active, e := validateRuntimeBridgeConfig([]byte(c.raw), 10087)
		if (e == nil) != c.valid || active != c.active {
			t.Fatalf("config fixture rejected unexpectedly: %v", e)
		}
	}
	// Linux proc fixture: loopback only, reject any same-port wildcard/IPv6.
	row := "sl local_address rem_address st\n 0: 0100007F:2767 00000000:0000 0A 0:0 00:0 00000000 0 0 123\n"
	if got, e := runtimeBridgeSocketRows(row, 10087, false); e != nil || len(got) != 1 || got[0] != "socket:[123]" {
		t.Fatalf("socket fixture %v %v", got, e)
	}
	if _, e := runtimeBridgeSocketRows(strings.Replace(row, "0100007F", "00000000", 1), 10087, false); e == nil {
		t.Fatal("wildcard accepted")
	}
	if _, e := runtimeBridgeSocketRows(row, 10087, true); e == nil {
		t.Fatal("IPv6 accepted")
	}
}

func TestQualifiedRuntimeMetadataRecoveryClassification(t *testing.T) {
	none := []byte(`{"inbounds":[]}`)
	bridge := []byte(`{"inbounds":[{"tag":"tuic-bridge","listen":"127.0.0.1","port":10087,"protocol":"vless"}]}`)
	bad := []byte(`{"inbounds":[{"tag":"bad","port":10087}]}`)
	for _, p := range []struct {
		cur, old []byte
		want     bool
		ok       bool
	}{{none, bridge, true, true}, {bridge, none, true, true}, {none, none, false, true}, {none, nil, false, false}, {bad, bridge, true, true}, {bad, none, false, true}, {bridge, bad, false, false}} {
		got, e := runtimeBridgeClassification(p.cur, p.old, 10087, true)
		if (e == nil) != p.ok || got != p.want {
			t.Fatal("wrong recovery classification", e)
		}
	}
	if _, e := runtimeBridgeClassification(bad, bridge, 10087, false); e == nil {
		t.Fatal("malformed normal configuration accepted")
	}
	if _, e := LoadQualifiedRuntimeMetadataForRecovery(context.Background(), nil, "bad domain", nil); !errors.Is(e, migrate.ErrProductionLocked) {
		t.Fatal("recovery gate bypass", e)
	}
}
