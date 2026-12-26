package settings

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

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
func eq(t *testing.T, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(canonical(t, got), canonical(t, want)) {
		t.Errorf("got %#v\nwant %#v", got, want)
	}
}
func TestBaselineSettings(t *testing.T) {
	raw, e := os.ReadFile("testdata/baseline.json")
	if e != nil {
		t.Fatal(e)
	}
	var g struct {
		Version string
		Now     int64
		Cases   []struct {
			Action                      string
			Form                        Form
			Initial, Expected, Response Document
			Effects                     []string
		}
	}
	if e = json.Unmarshal(raw, &g); e != nil {
		t.Fatal(e)
	}
	if g.Version != "3.1.5" || len(g.Cases) != 32 {
		t.Fatal("baseline identity mismatch")
	}
	o := Options{Now: time.Unix(g.Now, 0), Hex: func(n int) (string, error) { return strings.Repeat("ab", n), nil }}
	for i, c := range g.Cases {
		t.Run(c.Action+"/"+string(rune('A'+i)), func(t *testing.T) {
			state := cloneDoc(c.Initial)
			var r Result
			var e error
			switch c.Action {
			case "telegram-save":
				plan, err := PlanTelegram(c.Form)
				e = err
				if err == nil {
					effects := []string{}
					if plan.RequiredEffect != "" {
						effects = append(effects, plan.RequiredEffect)
						if _, fail := CommitTelegramWith(state, plan, false, o.Now); fail == nil {
							t.Fatal("external effect bypassed")
						}
						eq(t, state, c.Initial)
					}
					eq(t, effects, c.Effects)
					r, e = CommitTelegramWith(state, plan, true, o.Now)
				}
			case "custom-preset":
				items := []Document{}
				for _, p := range array(state["presets"]) {
					items = append(items, object(p))
				}
				var next []Document
				next, r, e = CustomPresetWith(items, c.Form, o)
				if e == nil {
					state["presets"] = next
				}
			default:
				r, e = ApplyWith(state, c.Action, c.Form, o)
			}
			response := Document{"status": 200}
			if e != nil {
				var he *HTTPError
				if !errors.As(e, &he) {
					t.Fatal(e)
				}
				response["status"] = he.Status
				if he.HTML != "" {
					response["html"] = he.HTML
				} else {
					response["body"] = he.Body
				}
				eq(t, state, c.Initial)
			} else if r.Redirect != "" {
				response["status"] = 303
				response["redirect"] = r.Redirect
			} else {
				response["body"] = r.Body
			}
			expected := cloneDoc(c.Expected)
			// Legacy /plans-save called audit() before save(d) and then
			// accidentally overwrote the newly appended event with stale d.
			// Retain the intended audit atomically instead; explicit divergence.
			if c.Action == "plans-save" && e == nil && r.Audit != nil {
				if _, exists := expected["audit"]; exists {
					t.Fatal("baseline no longer matches stale-audit fixture")
				}
				AppendAudit(expected, *r.Audit, o.Now)
			}
			eq(t, state, expected)
			eq(t, response, c.Response)
		})
	}
}
func TestNotifications(t *testing.T) {
	input := Document{"items": []any{Document{"kind": "available", "read": false}, Document{"kind": "release", "read": true}, Document{"kind": "node", "read": false}, "invalid"}, "old": 1}
	copy := cloneDoc(input)
	_, r, e := Notifications(input, "notifications")
	if e != nil || r.Body["unread"] != 1 {
		t.Fatal(r, e)
	}
	next, r, e := Notifications(input, "notifications-read")
	if e != nil {
		t.Fatal(e)
	}
	eq(t, r.Body, Document{"ok": true})
	eq(t, next, Document{"items": []Document{{"kind": "available", "read": true}, {"kind": "release", "read": true}}})
	eq(t, input, copy)
	next, _, e = Notifications(input, "notifications-clear")
	if e != nil {
		t.Fatal(e)
	}
	eq(t, next, Document{"items": []Document{}})
}
func TestAtomicOnErrorAndAuditCap(t *testing.T) {
	state := Document{"plans": []any{Document{"id": "a"}}, "trial": Document{"old": 1}}
	before := cloneDoc(state)
	if _, e := ApplyWith(state, "plans-save", Form{"operation": "create", "name": "plan", "vless": "1"}, Options{Hex: func(int) (string, error) { return "", errors.New("RNG unavailable") }}); e == nil {
		t.Fatal("unexpected success")
	}
	eq(t, state, before)
	for i := 0; i < 510; i++ {
		AppendAudit(state, Audit{"test", "", strings.Repeat("b", 400)}, time.Unix(int64(i), 0))
	}
	if got := array(state["audit"]); len(got) != 500 || object(got[0])["ts"] != int64(10) || len(stringValue(object(got[0])["details"])) != 300 {
		t.Fatal("audit cap")
	}
}
func TestMalformedAndBounds(t *testing.T) {
	d := Document{}
	if _, e := Apply(d, "alerts-save", Form{"load": "NaN"}); e == nil {
		t.Fatal("NaN accepted")
	}
	if _, _, e := CustomPreset(nil, Form{"operation": "create", "name": "x", "html": strings.Repeat("Я", 524289)}); e == nil {
		t.Fatal("UTF-8 byte limit bypass")
	}
	items := make([]any, 60)
	for i := range items {
		items[i] = Document{"kind": "release", "read": false}
	}
	next, _, e := Notifications(Document{"items": items}, "read")
	if e != nil || len(array(next["items"])) != 50 {
		t.Fatal("note cap")
	}
}

func TestRegistryLimitsPreserveState(t *testing.T) {
	cases := []struct {
		action, key string
		count       int
		form        Form
	}{
		{"plans-save", "plans", 32, Form{"operation": "create", "name": "plan", "vless": "1"}},
		{"invite-action", "invites", 64, Form{"operation": "create", "name": "invite"}},
	}
	for _, c := range cases {
		items := make([]any, c.count)
		for i := range items {
			items[i] = Document{"id": "existing"}
		}
		state := Document{c.key: items}
		before := cloneDoc(state)
		if _, e := Apply(state, c.action, c.form); e == nil {
			t.Errorf("%s exceeded cap", c.action)
		}
		eq(t, state, before)
	}
	items := make([]Document, 20)
	for i := range items {
		items[i] = Document{"id": "custom-existing", "name": "Existing", "description": "Example", "html": "<p>x</p>"}
	}
	if _, _, e := CustomPreset(items, Form{"operation": "create", "name": "next", "html": "<p>x</p>"}); e == nil {
		t.Fatal("exceeded preset cap")
	}
	// Updating existing code at max capacity is legal and preserves usage count.
	codes := Document{}
	for i := 0; i < 50; i++ {
		key := "X" + string(rune('A'+i/26)) + string(rune('A'+i%26))
		codes[key] = Document{"bonus_days": 1, "used": 2}
	}
	state := Document{"promo": Document{"codes": codes}}
	before := cloneDoc(state)
	if _, e := Apply(state, "promo-create", Form{"code": "NEW", "bonus_days": "2"}); e == nil {
		t.Fatal("exceeded promo cap")
	}
	eq(t, state, before)
	if _, e := Apply(state, "promo-create", Form{"code": "XAA", "bonus_days": "2"}); e != nil {
		t.Fatal(e)
	}
	if got := intValue(object(object(object(state["promo"])["codes"])["XAA"])["used"], 0); got != 2 {
		t.Fatal("lost use count")
	}
}
