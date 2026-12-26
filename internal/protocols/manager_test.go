package protocols

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestManagerGolden(t *testing.T) {
	var gold struct {
		Initial, Normalized Object
		Occupied            []int
		Cases               []struct {
			Op                     string
			Request, Result, State Object
			Error                  string
		}
	}
	fixture(t, "manager.json", &gold)
	got, e := NormalizeManagerState(gold.Initial)
	if e != nil {
		t.Fatal(e)
	}
	equivalent(t, got, gold.Normalized)
	state := gold.Initial
	n := 0
	m := ClientManager{Load: func() (Object, error) { return state, nil }, Save: func(d Object) error { state = d; return nil }, Apply: func(_, _ Object) error { return nil }, OccupiedTCP: gold.Occupied, Now: func() time.Time { return time.Unix(1700000000, 0) }, RandomBytes: func(b []byte) error {
		for i := range b {
			b[i] = byte(n + i)
		}
		n += len(b)
		return nil
	}}
	for i, c := range gold.Cases {
		t.Run(fmt.Sprintf("%02d-%s", i, c.Op), func(t *testing.T) {
			var res Object
			var err error
			switch c.Op {
			case "add":
				res, err = m.Add(c.Request)
			case "edit":
				var enabled *bool
				var name *string
				if v, ok := c.Request["enabled"].(bool); ok {
					enabled = &v
				}
				if v, ok := c.Request["name"].(string); ok {
					name = &v
				}
				res, err = m.SetUser(str(c.Request["uid"]), enabled, name)
			case "delete":
				res, err = m.Delete(str(c.Request["uid"]))
			}
			if c.Error != "" {
				if err == nil || err.Error() != c.Error {
					t.Fatalf("expected %q got %v", c.Error, err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				equivalent(t, res, c.Result)
			}
			status, e := m.Status()
			if e != nil {
				t.Fatal(e)
			}
			equivalent(t, status, c.State)
		})
	}
}
func TestManagerTransactionRollback(t *testing.T) {
	state := Object{"users": []Object{}, "traffic": Object{}, "subscriptions": []Object{}}
	original, _ := clone(state)
	sentinel := errors.New("apply failed")
	saves, applies := 0, 0
	m := ClientManager{Load: func() (Object, error) { return state, nil }, Save: func(d Object) error { saves++; state = d; return nil }, Apply: func(next, prev Object) error {
		applies++
		if applies == 1 {
			return sentinel
		}
		equivalent(t, next, original)
		return nil
	}}
	if _, e := m.Add(Object{"protocol": "web", "name": "fail"}); !errors.Is(e, sentinel) {
		t.Fatalf("got %v", e)
	}
	if saves != 0 || applies != 2 {
		t.Fatalf("saves %d applies %d", saves, applies)
	}
	equivalent(t, state, original)
	m.Apply = nil
	if _, e := m.Add(Object{"protocol": "web", "name": "fail"}); e == nil {
		t.Fatal("missing apply accepted")
	}
	m.Apply = func(next, prev Object) error { applies++; return nil }
	m.Save = func(d Object) error { return sentinel }
	if _, e := m.Add(Object{"protocol": "web", "name": "fail"}); !errors.Is(e, sentinel) {
		t.Fatalf("got %v", e)
	}
	if applies != 4 {
		t.Fatalf("expected apply + rollback, got %d", applies)
	}
	equivalent(t, state, original)
	m.Save = func(d Object) error { state = d; return nil }
	u, e := m.Add(Object{"protocol": "awg31", "name": "AWG"})
	if e != nil {
		t.Fatal(e)
	}
	if e = AWGValidateUser(u); e != nil {
		t.Fatal(e)
	}
}

func TestManagerSubscriptionTransaction(t *testing.T) {
	type step struct {
		Mode                string
		Req, Data, Response Object
		Error, Code         string
		Status              int
	}
	var steps []step
	fixture(t, "subscriptions.json", &steps)
	state := Object{"users": []Object{{"id": "legacy", "protocol": "web", "custom": Object{"hello": []any{1, "x"}}}}, "unknown": "preserved"}
	n := 0
	applies := 0
	m := ClientManager{Load: func() (Object, error) { return state, nil }, Save: func(d Object) error { state = d; return nil }, Apply: func(next, previous Object) error { applies++; return nil }, Now: func() time.Time { return time.Unix(1700000000, 0) }, RandomBytes: func(b []byte) error {
		for i := range b {
			b[i] = byte(n + i)
		}
		n += len(b)
		return nil
	}}
	runtimeSteps := 0
	for i, s := range steps {
		var r Object
		var e error
		orig, _ := clone(state)
		if s.Mode == "mutate" {
			r, e = m.MutateSubscription(s.Req)
		} else {
			r, e = m.IssueSubscription(s.Req)
		}
		if s.Error != "" {
			var se *SubscriptionError
			if !errors.As(e, &se) || se.Status != s.Status || se.Code != s.Code || se.Message != s.Error {
				t.Fatalf("step %d: %v", i, e)
			}
			equivalent(t, state, orig)
			continue
		}
		if e != nil {
			t.Fatalf("step %d: %v", i, e)
		}
		equivalent(t, r, s.Response)
		if !equalManager(Object{"users": orig["users"]}, Object{"users": state["users"]}) {
			runtimeSteps++
		}
	}
	if runtimeSteps == 0 || runtimeSteps != applies {
		t.Fatalf("expected %d runtime changes, got %d", runtimeSteps, applies)
	}
}
