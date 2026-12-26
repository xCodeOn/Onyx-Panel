package migrate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

func makePreflightFixture(t *testing.T, active bool) ([5]profilesObject, []byte) {
	t.Helper()
	key := bytes.Repeat([]byte{7}, 32)
	users := []protocols.Object{{"id": "0123456789abcdef", "protocol": "tuic", "secret": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "enabled": active}, {"id": "0123456789abcdee", "protocol": "vless", "secret": "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee", "enabled": true}}
	cfg := protocols.XrayRenderConfig{Path: "/vless-0123456789abcdef01234567", TLSReady: true, TUICManagedExternally: true, TUICStatsAddress: "127.0.0.1:10086", TUICBridgeKey: key, TUICBridgePort: 10087, TUICBridgeOccupied: []int{}}
	x, e := protocols.RenderXray(cfg, users)
	if e != nil {
		t.Fatal(e)
	}
	tuic, e := protocols.RenderTUIC(cfg, users)
	if e != nil {
		t.Fatal(e)
	}
	if tuic == nil {
		tuic = protocols.Object{"inbounds": []any{}}
	}
	docs := [5]profilesObject{x, tuic, {"users": users, "subscriptions": []any{}}, {}, {"profiles": []any{protocols.Object{"name": "default", "secret": "fixture", "backend": "127.0.0.1:2398", "carrier_mode": "https"}}}}
	for i, d := range docs {
		b, _ := json.Marshal(d)
		docs[i], e = preflightObject(b)
		if e != nil {
			t.Fatal(e)
		}
	}
	return docs, key
}
func TestDualCoreMigrationPreflight(t *testing.T) {
	for _, enable := range []bool{false, true} {
		d, key := makePreflightFixture(t, enable)
		if e := validatePreprovisionedDualCore(d[0], d[1], d[2], d[3], d[4], key, 10087, "/vless-0123456789abcdef01234567", false); e != nil {
			t.Fatal(e)
		}
	}
	for _, kind := range []string{"legacy-tuic", "stale-stats", "invalid-bridge-user", "missing-tuic", "bad-bridge-route", "extra-relay", "zero-key"} {
		t.Run(kind, func(t *testing.T) {
			d, key := makePreflightFixture(t, true)
			switch kind {
			case "legacy-tuic":
				d[0]["inbounds"] = append(d[0]["inbounds"].([]any), protocols.Object{"tag": "legacy", "protocol": "tuic"})
			case "stale-stats":
				delete(d[0], "stats")
			case "invalid-bridge-user":
				for _, v := range d[0]["inbounds"].([]any) {
					m := v.(map[string]any)
					if m["tag"] == "tuic-bridge" {
						m["listen"] = "0.0.0.0"
					}
				}
			case "missing-tuic":
				d[1] = protocols.Object{"inbounds": []any{}}
			case "bad-bridge-route":
				d[1]["route"] = protocols.Object{"final": "direct"}
			case "extra-relay":
				d[4]["profiles"] = append(d[4]["profiles"].([]any), protocols.Object{"name": "panel:extra"})
			case "zero-key":
				key = make([]byte, 32)
			}
			if e := validatePreprovisionedDualCore(d[0], d[1], d[2], d[3], d[4], key, 10087, "/vless-0123456789abcdef01234567", false); e == nil {
				t.Fatal("unsafe dual core accepted")
			}
		})
	}
}
func TestDualCorePreflightMetadataAndGate(t *testing.T) {
	if _, e := preflightDigest([]byte(strings.Repeat("a", 64) + "\n")); e != nil {
		t.Fatal(e)
	}
	for _, x := range []string{" " + strings.Repeat("a", 64), strings.Repeat("0", 64), strings.Repeat("A", 64), strings.Repeat("a", 64) + "\n\n"} {
		if _, e := preflightDigest([]byte(x)); e == nil {
			t.Fatal("invalid pin accepted")
		}
	}
	if p, e := preflightBridgePort([]byte("10087\n")); e != nil || p != 10087 {
		t.Fatal(e)
	}
	for _, x := range []string{"10086", "010087", "+10087", "10087\n\n"} {
		if _, e := preflightBridgePort([]byte(x)); e == nil {
			t.Fatal("invalid port accepted")
		}
	}
	if e := preflightInstalledDualCore(context.Background(), nil); !errors.Is(e, ErrProductionLocked) {
		t.Fatal("preflight gate bypass")
	}
	if e := (&liveReleaseRunner{}).Preflight(context.Background(), Candidate{Root: "/", Generation: "next"}); !errors.Is(e, ErrProductionLocked) {
		t.Fatal("direct preflight gate bypass")
	}
}

func TestDualCorePreflightKernelRows(t *testing.T) {
	row := "sl local_address rem_address st\n 0: 0100007F:2767 00000000:0000 0A 0:0 00:0 00000000 0 0 123\n"
	if got, e := preflightBridgeRows(row, 10087, false, false); e != nil || len(got) != 1 || got[0] != "socket:[123]" {
		t.Fatal(got, e)
	}
	for _, c := range []struct {
		raw       string
		ipv6, udp bool
	}{{strings.Replace(row, "0100007F", "00000000", 1), false, false}, {row, true, false}, {row, false, true}} {
		if _, e := preflightBridgeRows(c.raw, 10087, c.ipv6, c.udp); e == nil {
			t.Fatal("unsafe selected port accepted")
		}
	}
}

func TestDualCoreProspectiveDigestOnlyOnMissing(t *testing.T) {
	a := []byte(strings.Repeat("a", 64) + "\n")
	b := []byte(strings.Repeat("b", 64) + "\n")
	p := map[string][]byte{XrayDigestPath: a}
	if got, e := preflightDigestMetadata(XrayDigestPath, nil, os.ErrNotExist, p); e != nil || got != strings.Repeat("a", 64) {
		t.Fatal(got, e)
	}
	if _, e := preflightDigestMetadata(XrayDigestPath, a, nil, p); e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct {
		path string
		raw  []byte
		err  error
	}{{XrayDigestPath, b, nil}, {XrayDigestPath, nil, os.ErrPermission}, {XrayDigestPath, []byte("broken"), nil}, {TUICBridgeKeyPath, nil, os.ErrNotExist}} {
		if _, e := preflightDigestMetadata(x.path, x.raw, x.err, p); e == nil {
			t.Fatal("unsafe metadata overlay accepted")
		}
	}
}

func TestDualCoreLegacyNodeKeyPreservesExactInput(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	raw := []byte(key + "\n")
	before := append([]byte(nil), raw...)
	if e := preflightLegacyNodeKey(raw); e != nil || !bytes.Equal(before, raw) {
		t.Fatal("valid legacy node key changed", e)
	}
	for _, v := range []string{"", key + "=", key[:42], key[:42] + "!", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 31))} {
		if e := preflightLegacyNodeKey([]byte(v)); e == nil {
			t.Fatal("invalid node key accepted")
		}
	}
}

func TestDualCoreDormantUnitStatus(t *testing.T) {
	for _, c := range []struct {
		l, a, p, u   string
		creating, ok bool
	}{{"not-found", "inactive", "0", "", true, true}, {"not-found", "inactive", "0", "disabled", false, true}, {"loaded", "inactive", "0", "disabled", false, true}, {"loaded", "inactive", "0", "disabled", true, false}, {"loaded", "active", "123", "enabled", false, false}, {"not-found", "inactive", "123", "", true, false}, {"loaded", "inactive", "0", "enabled", false, false}, {"loaded", "inactive", "0", "", false, false}, {"error", "inactive", "0", "", false, false}} {
		if e := validateDormantTUICUnitState(c.l, c.a, c.p, c.u, c.creating); (e == nil) != c.ok {
			t.Fatal("wrong dormant service status result", e)
		}
	}
}
