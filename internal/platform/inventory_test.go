package platform

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestReadOnlyPortAndDefaultRouteInventory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "net")
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	write := func(n, v string) {
		if e := os.WriteFile(filepath.Join(dir, n), []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
	}
	header := "sl local_address rem_address st\n"
	write("tcp", header+"0: 0100007F:1F9A 00000000:0000 0A\n1: 0100007F:1F9B 0100007F:0100 01\n")
	write("udp", header+"0: 00000000:20FB 00000000:0000 07\n1: 0100007F:20FC 0100007F:0100 01\n")
	tcp, udp, e := ReadPortInventory(root)
	if e != nil || !reflect.DeepEqual(tcp, []int{8090}) || !reflect.DeepEqual(udp, []int{8443, 8444}) {
		t.Fatal(tcp, udp, e)
	}
	routes := "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
	write("route", routes+"eth0 00000000 01000000 0003 0 0 10 00000000 0 0 0\neth1 00000000 01000000 0003 0 0 50 00000000 0 0 0\n")
	if s, e := DefaultIPv4Interface(root); e != nil || s != "eth0" {
		t.Fatal(s, e)
	}
	write("route", routes+"eth0 00000000 01000000 0003 0 0 10 00000000 0 0 0\neth1 00000000 01000000 0003 0 0 10 00000000 0 0 0\n")
	if _, e := DefaultIPv4Interface(root); e == nil {
		t.Fatal("ambiguous route accepted")
	}
}
