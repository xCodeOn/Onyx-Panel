package protocols

import "testing"

func TestTUICBridgePortReservations(t *testing.T) {
	if _, _, e := ManagerAllocatePorts(nil, "10087", nil); e == nil {
		t.Fatal("new MTProto conflict accepted")
	}
	if _, _, e := ManagerAllocatePorts(nil, "10119", nil); e == nil {
		t.Fatal("end of reservation accepted")
	}
	if p, _, e := ManagerAllocatePorts(nil, "10120", nil); e != nil || p != 10120 {
		t.Fatal(p, e)
	}
	if _, e := ApplyBypassForm(Object{}, Object{"hopping_ports": "10090"}); e == nil {
		t.Fatal("new hopping conflict accepted")
	}
	old := Object{"hopping_ports": []any{10090}}
	v, e := ApplyBypassForm(old, Object{"hopping_ports": "10090"})
	if e != nil || len(v["hopping_ports"].([]int)) != 1 || v["hopping_ports"].([]int)[0] != 10090 {
		t.Fatal("legacy allocation silently changed", v, e)
	}
}
