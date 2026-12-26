package cascade

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func fixture(t *testing.T) Record {
	t.Helper()
	raw, e := os.ReadFile("testdata/baseline.json")
	if e != nil {
		t.Fatal(e)
	}
	var d Record
	if e = json.Unmarshal(raw, &d); e != nil {
		t.Fatal(e)
	}
	return d
}
func canonical(t *testing.T, v any) any {
	t.Helper()
	raw, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	var d any
	if e = json.Unmarshal(raw, &d); e != nil {
		t.Fatal(e)
	}
	return d
}
func equal(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(canonical(t, got), canonical(t, want)) {
		t.Errorf("got %#v want %#v", got, want)
	}
}
func records(v any) []Record {
	out := []Record{}
	for _, r := range v.([]any) {
		out = append(out, r.(map[string]any))
	}
	return out
}
func TestBaselineParse(t *testing.T) {
	for _, c := range records(fixture(t)["parse"]) {
		t.Run(str(c["link"]), func(t *testing.T) {
			v, e := ParseLink(str(c["link"]))
			if want := str(c["error"]); want != "" {
				if e == nil || e.Error() != want {
					t.Fatalf("got %v want %v", e, want)
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			equal(t, v, c["expected"])
			equal(t, TransportLabel(v), c["transport_label"])
			equal(t, BuildOutbound(v, "test"), c["outbound"])
		})
	}
}
func TestBaselineRoutes(t *testing.T) {
	data := fixture(t)
	cs, us := records(data["cascades"]), records(data["users"])
	by, all, carries := RouteAssignment(cs, us)
	equal(t, by, data["by_tag"])
	equal(t, all, data["all_tag"])
	equal(t, carries, data["carries"])
	out, rules := XrayAdditions(cs, us, true)
	equal(t, out, data["outbounds"])
	equal(t, rules, data["rules"])
	equal(t, XrayBalancer(cs, true), data["balancer"])
	path := filepath.Join(t.TempDir(), "cascade.json")
	if e := Save(path, cs); e != nil {
		t.Fatal(e)
	}
	equal(t, Load(path), cs)
	if info, e := os.Stat(path); e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("wrong file permissions")
	}
	if e := os.WriteFile(path, []byte("malformed"), 0600); e != nil {
		t.Fatal(e)
	}
	if len(Load(path)) != 0 {
		t.Fatal("malformed load")
	}
}
func TestPrepareReject(t *testing.T) {
	link := str(records(fixture(t)["parse"])[0]["link"])
	if _, e := Prepare(link, "", "node.example.com", nil); e == nil {
		t.Fatal("self target accepted")
	}
	r, e := Prepare(link, "", "other.example.com", nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Prepare(link, "", "other.example.com", []Record{r}); e == nil {
		t.Fatal("duplicate accepted")
	}
	if len(str(r["id"])) != 16 {
		t.Fatal("incorrect id")
	}
}

func TestPrepareSavePreservesTimestamp(t *testing.T) {
	link := str(records(fixture(t)["parse"])[0]["link"])
	r, e := Prepare(link, "fixture", "other.example.com", nil)
	if e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(t.TempDir(), "c.json")
	if e = Save(path, []Record{r}); e != nil {
		t.Fatal(e)
	}
	loaded := Load(path)
	if len(loaded) != 1 {
		t.Fatal("missing record")
	}
	want, _ := integer(r["created_at"])
	got, _ := integer(loaded[0]["created_at"])
	if got == 0 || got != want {
		t.Fatalf("timestamp changed %d to %d", want, got)
	}
	// Legacy tolerates individual non-object rows and preserves valid entries.
	raw, _ := json.Marshal([]any{"invalid", loaded[0], nil})
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if len(Load(path)) != 1 {
		t.Fatal("valid row lost")
	}
}

func TestSpeedReceiptAndUnknownConfigRoundTrip(t *testing.T) {
	r, e := Prepare("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@upstream.example.test:443?security=tls&type=tcp", "Fixture", "example.test", nil)
	if e != nil {
		t.Fatal(e)
	}
	r["speed"] = Record{"ok": true, "mbps": 42.5, "seconds": 2.5, "checked_at": 1700000000}
	r["future_config"] = Record{"preserved": true}
	r["pending"] = true
	r["op_error"] = "fixture job"
	path := filepath.Join(t.TempDir(), "cascade.json")
	if e = Save(path, []Record{r}); e != nil {
		t.Fatal(e)
	}
	rows := Load(path)
	if len(rows) != 1 {
		t.Fatal("missing record")
	}
	if speed := record(rows[0]["speed"]); speed == nil || speed["ok"] != true || speed["mbps"] != 42.5 {
		t.Fatal("valid speed receipt lost on reload")
	}
	if record(rows[0]["future_config"])["preserved"] != true || rows[0]["pending"] != true || rows[0]["op_error"] != "fixture job" {
		t.Fatal("future or job state lost")
	}
	r["speed"] = Record{"ok": true, "mbps": 0.0, "seconds": 0.0, "checked_at": 1700000000}
	n, e := Normalize(r)
	if e != nil {
		t.Fatal(e)
	}
	if speed := record(n["speed"]); speed != nil && speed["ok"] == true {
		t.Fatal("invalid speed marked as successful")
	}
}
