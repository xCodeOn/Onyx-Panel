package platform

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testCheckDomain = "fixture.example.com"
const testTLSLink = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@fixture.example.com:443?encryption=none&security=tls&sni=fixture.example.com&fp=chrome&type=xhttp&host=fixture.example.com&path=%2Fvless-0123456789abcdef01234567&mode=auto&alpn=h2#fixture"

func realityTestLink() string {
	return "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@fixture.example.com:8443?encryption=none&security=reality&flow=xtls-rprx-vision&pbk=" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + "&fp=chrome&sni=front.example.com&sid=0123456789abcdef&spx=%2F&type=tcp"
}
func TestClientCheckConfig(t *testing.T) {
	user, password := strings.Repeat("a", 24), strings.Repeat("b", 24)
	for _, link := range []string{testTLSLink, realityTestLink()} {
		d, e := BuildVLESSCheckConfig(link, testCheckDomain, 49152, user, password)
		if e != nil {
			t.Fatal(e)
		}
		in := d["inbounds"].([]checkObject)[0]
		if in["listen"] != "127.0.0.1" || in["port"] != 49152 || in["protocol"] != "socks" {
			t.Fatal("non-local listener")
		}
		settings := in["settings"].(checkObject)
		if settings["auth"] != "password" || settings["udp"] != false || settings["accounts"].([]checkObject)[0]["pass"] != password {
			t.Fatal("missing temporary authentication")
		}
		out := d["outbounds"].([]checkObject)[0]
		target := out["settings"].(checkObject)["vnext"].([]checkObject)[0]
		if target["address"] != testCheckDomain {
			t.Fatal("target changed")
		}
		stream := out["streamSettings"].(checkObject)
		if strings.Contains(link, "security=tls") {
			if stream["tlsSettings"].(checkObject)["allowInsecure"] != false || stream["network"] != "xhttp" {
				t.Fatal("TLS not strict")
			}
		} else if stream["realitySettings"].(checkObject)["serverName"] != "front.example.com" || target["users"].([]checkObject)[0]["flow"] != "xtls-rprx-vision" {
			t.Fatal("reality mapping mismatch")
		}
	}
	for _, link := range []string{strings.Replace(testTLSLink, testCheckDomain, "other.example", 1), strings.Replace(testTLSLink, "#fixture", "&allowInsecure=1#fixture", 1), strings.Replace(testTLSLink, "security=tls", "security=none", 1), strings.Replace(testTLSLink, "sni="+testCheckDomain, "sni=foreign.example", 1), strings.Replace(testTLSLink, "#fixture", "&type=ws#fixture", 1), strings.Replace(testTLSLink, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "bogus", 1)} {
		if _, e := BuildVLESSCheckConfig(link, testCheckDomain, 49152, user, password); e == nil {
			t.Fatal("unsafe link accepted")
		}
	}
}

type fakeCheckProcess struct {
	ready, stopped    int
	readyErr, stopErr error
}

func (p *fakeCheckProcess) Ready(_ context.Context, port int) error {
	p.ready++
	if port != 49152 {
		return errors.New("wrong port")
	}
	return p.readyErr
}
func (p *fakeCheckProcess) Stop() error { p.stopped++; return p.stopErr }
func TestClientCheckEffectLifecycle(t *testing.T) {
	for _, name := range []string{"success", "launch", "readiness", "probe", "stop", "bad-ip", "invalid"} {
		t.Run(name, func(t *testing.T) {
			p := &fakeCheckProcess{}
			reserveCalls, releases, launches, probes := 0, 0, 0, 0
			var path, user, pass string
			deps := VLESSCheckDependencies{Reserve: func() (int, func() error, error) {
				reserveCalls++
				return 49152, func() error { releases++; return nil }, nil
			}, Launch: func(_ context.Context, configPath string) (VLESSCheckProcess, error) {
				launches++
				path = configPath
				if releases != 1 {
					t.Fatal("port not released before process start")
				}
				st, e := os.Stat(configPath)
				if e != nil || st.Mode().Perm() != 0600 {
					t.Fatal("config permissions")
				}
				st, e = os.Stat(filepath.Dir(configPath))
				if e != nil || st.Mode().Perm() != 0700 {
					t.Fatal("directory permissions")
				}
				raw, e := os.ReadFile(configPath)
				if e != nil {
					t.Fatal(e)
				}
				var doc struct {
					Inbounds []struct {
						Settings struct{ Accounts []struct{ User, Pass string } }
					}
				}
				if e = json.Unmarshal(raw, &doc); e != nil {
					t.Fatal(e)
				}
				if len(doc.Inbounds) != 1 || len(doc.Inbounds[0].Settings.Accounts) != 1 {
					t.Fatal("missing SOCKS account")
				}
				user = doc.Inbounds[0].Settings.Accounts[0].User
				pass = doc.Inbounds[0].Settings.Accounts[0].Pass
				if name == "launch" {
					return p, errors.New("secret link leaked by fake")
				}
				return p, nil
			}, Probe: func(_ context.Context, proc VLESSCheckProcess, port int, u, pw string) (VLESSCheckResult, error) {
				probes++
				if proc != p || port != 49152 || p.ready != 1 || u != user || pw != pass || u == pw {
					t.Fatal("temporary probe credentials mismatch")
				}
				if name == "probe" {
					return VLESSCheckResult{}, errors.New("secret raw VLESS")
				}
				if name == "bad-ip" {
					return VLESSCheckResult{IP: "127.0.0.1"}, nil
				}
				return VLESSCheckResult{IP: "8.8.8.8", Delay: 35, Speed: 1000000}, nil
			}}
			if name == "readiness" {
				p.readyErr = errors.New("not owner")
			}
			if name == "stop" {
				p.stopErr = errors.New("cannot clean")
			}
			checker, e := NewVLESSChecker(testCheckDomain, t.TempDir(), deps)
			if e != nil {
				t.Fatal(e)
			}
			link := testTLSLink
			if name == "invalid" {
				link = "http://bad"
			}
			result, e := checker.Check(context.Background(), link)
			if name == "success" {
				if e != nil || result.IP != "8.8.8.8" || result.Delay != 35 || result.Speed != 1000000 || probes != 1 {
					t.Fatal(result, e)
				}
			} else {
				if e == nil || strings.Contains(e.Error(), "secret") {
					t.Fatalf("invalid result %v %v", result, e)
				}
			}
			if name == "invalid" {
				if reserveCalls != 0 || launches != 0 || probes != 0 {
					t.Fatal("invalid source triggered effects")
				}
				return
			}
			if reserveCalls != 1 || releases != 1 || launches != 1 || p.stopped != 1 {
				t.Fatalf("lifecycle mismatch %d %d %d %d", reserveCalls, releases, launches, p.stopped)
			}
			if _, e = os.Stat(path); !os.IsNotExist(e) {
				t.Fatal("temporary secret file retained")
			}
			if _, e = os.Stat(filepath.Dir(path)); !os.IsNotExist(e) {
				t.Fatal("temporary directory retained")
			}
		})
	}
}
func TestSOCKSHandshakeUsesRemoteDNS(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		read := func(n int) []byte {
			b := make([]byte, n)
			_, e := io.ReadFull(server, b)
			if e != nil {
				panic(e)
			}
			return b
		}
		if string(read(3)) != string([]byte{5, 1, 2}) {
			done <- errors.New("not auth-only")
			return
		}
		_, _ = server.Write([]byte{5, 2})
		head := read(2)
		u := string(read(int(head[1])))
		n := read(1)[0]
		pw := string(read(int(n)))
		if head[0] != 1 || u != "fixture-user" || pw != "fixture-password" {
			done <- errors.New("auth mismatch")
			return
		}
		_, _ = server.Write([]byte{1, 0})
		h := read(5)
		domain := string(read(int(h[4])))
		port := read(2)
		if h[0] != 5 || h[1] != 1 || h[3] != 3 || domain != "api.ipify.org" || string(port) != string([]byte{1, 187}) {
			done <- errors.New("SOCKS remote DNS/port mismatch")
			return
		}
		_, _ = server.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		done <- nil
	}()
	_ = client.SetDeadline(time.Now().Add(time.Second))
	if e := socksAuthConnect(client, "api.ipify.org", "fixture-user", "fixture-password"); e != nil {
		t.Fatal(e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if e := socksAuthConnect(client, "other.example", "fixture-user", "fixture-password"); e == nil {
		t.Fatal("arbitrary endpoint permitted")
	}
}

type checkRoundTrip func(*http.Request) (*http.Response, error)

func (f checkRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestProbeHTTPBounds(t *testing.T) {
	ctx := context.Background()
	client := &http.Client{Transport: checkRoundTrip(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", 130))), Header: make(http.Header), ContentLength: -1}, nil
	})}
	if _, _, e := checkHTTP(ctx, client, checkIPURL, 128); e == nil {
		t.Fatal("IP size bound bypass")
	}
	if _, _, e := checkHTTP(ctx, client, "https://other.example", 128); e == nil {
		t.Fatal("arbitrary URL")
	}
	client.Transport = checkRoundTrip(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("8.8.8.8")), Header: make(http.Header), ContentLength: 7}, nil
	})
	if n, b, e := checkHTTP(ctx, client, checkIPURL, 128); e != nil || n != 7 || string(b) != "8.8.8.8" {
		t.Fatal("IP probe fixture", n, string(b), e)
	}
}
func TestNativeClientCheckXrayParser(t *testing.T) {
	bin := os.Getenv("ONYX_XRAY_BINARY")
	if bin == "" {
		t.Skip("set verified Xray parser path")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("absolute parser path required")
	}
	for _, link := range []string{testTLSLink, realityTestLink()} {
		d, e := BuildVLESSCheckConfig(link, testCheckDomain, 49152, strings.Repeat("a", 24), strings.Repeat("b", 24))
		if e != nil {
			t.Fatal(e)
		}
		raw, e := json.Marshal(d)
		if e != nil {
			t.Fatal(e)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "check.json")
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, bin, "run", "-test", "-c", path)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "XRAY_LOCATION_ASSET=" + filepath.Dir(bin), "HOME=" + dir}
		out, e := cmd.CombinedOutput()
		cancel()
		if e != nil {
			t.Fatalf("real parser rejected config: %v %s", e, out)
		}
		t.Log("actual Xray parser accepted client config (no listener/network)")
	}
}
