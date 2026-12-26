package platform

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
)

const terseBanFixture = `table inet onyx_panel { # handle 1
 set ban4 { # handle 2
  type ipv4_addr
  flags dynamic,timeout
  timeout 1d
 }
 set ban6 { # handle 3
  type ipv6_addr
  flags dynamic,timeout
  timeout 1d
 }
 chain input { # handle 4
  type filter hook input priority -20; policy accept;
  ip saddr @ban4 counter packets 12 bytes 80 drop # handle 5
  ip6 saddr @ban6 counter packets 2 bytes 16 drop # handle 6
  tcp dport 9999 accept comment "admin" # handle 9
 }
 chain output { # handle 7
  type filter hook output priority -20; policy accept;
 }
}
`

func banElementFixture(set, ip, expires string) string {
	return "table inet onyx_panel {\n set " + set + " {\n elements = { " + ip + " timeout 1d expires " + expires + " }\n }\n}\n"
}
func TestOwnedBanAddsOnlyOneTimedElementAndIsIdempotent(t *testing.T) {
	created := false
	creates := 0
	var calls []Command
	b := OwnedBanController{Root: "/", Commands: executorFunc(func(_ context.Context, c Command) (Result, error) {
		calls = append(calls, c)
		if !allowedDefenseNFT(c.Args) {
			t.Fatal("unexpected mutation or read")
		}
		a := c.Args
		if a[0] == "-a" {
			return Result{Stdout: terseBanFixture}, nil
		}
		if a[0] == "create" {
			if created {
				t.Fatal("existing timeout extended")
			}
			created = true
			creates++
			return Result{}, nil
		}
		if a[1] == "get" {
			if !created {
				return Result{Code: 1}, nil
			}
			return Result{Stdout: banElementFixture("ban4", "192.0.2.7", "23h59m50s")}, nil
		}
		t.Fatal("unexpected action")
		return Result{}, nil
	})}
	rule, e := securitypolicy.BanFor("192.0.2.7")
	if e != nil {
		t.Fatal(e)
	}
	if e = b.BanOwned(context.Background(), rule); e != nil {
		t.Fatal(e)
	}
	if e = b.BanOwned(context.Background(), rule); e != nil || creates != 1 {
		t.Fatalf("idempotency failed %v %d", e, creates)
	}
	for _, c := range calls {
		for _, a := range c.Args {
			if a == "delete" || a == "flush" || a == "replace" {
				t.Fatal("admin-destructive action")
			}
		}
	}
}
func TestOwnedBanRejectsUnsafeSetPrecedenceAndReceipt(t *testing.T) {
	for _, table := range []string{strings.Replace(terseBanFixture, "flags dynamic,timeout", "flags dynamic", 1), strings.Replace(terseBanFixture, "timeout 1d", "timeout 2d", 1), strings.Replace(terseBanFixture, "  ip saddr @ban4", "  tcp dport 22 accept # handle 10\n  ip saddr @ban4", 1)} {
		calls := 0
		b := OwnedBanController{Root: "/", Commands: executorFunc(func(_ context.Context, c Command) (Result, error) {
			calls++
			if c.Args[0] != "-a" {
				t.Fatal("unsafe schema wrote a ban")
			}
			return Result{Stdout: table}, nil
		})}
		rule, _ := securitypolicy.BanFor("192.0.2.7")
		if e := b.BanOwned(context.Background(), rule); e == nil || calls != 1 {
			t.Fatal("unsafe schema accepted")
		}
	}
	b := OwnedBanController{Root: "/", Commands: executorFunc(func(_ context.Context, c Command) (Result, error) {
		if c.Args[0] == "-a" {
			return Result{Stdout: terseBanFixture}, nil
		}
		if c.Args[0] == "create" {
			t.Fatal("would overwrite existing unverified ban")
		}
		return Result{Stdout: "table inet onyx_panel { set ban4 { elements = { 192.0.2.7 } } }"}, nil
	})}
	rule, _ := securitypolicy.BanFor("192.0.2.7")
	if e := b.BanOwned(context.Background(), rule); e == nil {
		t.Fatal("permanent entry falsely confirmed")
	}
}
func TestOwnedBanAllowlistAndMissingPostcondition(t *testing.T) {
	for _, a := range [][]string{{"create", "element", "inet", "other", "ban4", "{", "192.0.2.7", "timeout", "24h", "}"}, {"create", "element", "inet", "onyx_panel", "ban4", "{", "127.0.0.1", "timeout", "24h", "}"}, {"create", "element", "inet", "onyx_panel", "ban6", "{", "192.0.2.7", "timeout", "24h", "}"}, {"create", "element", "inet", "onyx_panel", "ban4", "{", "192.0.2.7;flush", "timeout", "24h", "}"}, {"create", "element", "inet", "onyx_panel", "ban4", "{", "192.0.2.7", "timeout", "48h", "}"}} {
		if allowedNFT(a) {
			t.Fatalf("unsafe args allowed %v", a)
		}
	}
	b := OwnedBanController{Root: "/", Commands: executorFunc(func(_ context.Context, c Command) (Result, error) {
		if c.Args[0] == "-a" {
			return Result{Stdout: terseBanFixture}, nil
		}
		if c.Args[0] == "create" {
			return Result{}, nil
		}
		return Result{Code: 1}, nil
	})}
	rule, _ := securitypolicy.BanFor("2001:db8::7")
	if e := b.BanOwned(context.Background(), rule); e == nil {
		t.Fatal("unobserved mutation reported success")
	}
	rule.Timeout = 48 * time.Hour
	if e := b.BanOwned(context.Background(), rule); e == nil {
		t.Fatal("nonfixed timeout accepted")
	}
}
