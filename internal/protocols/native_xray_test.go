package protocols

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Optional real parser validation with the baseline-pinned binary. No core is
// started or listens on any port: only `run -test` is invoked. The binary and
// asset directory must be explicitly provided by a release validator.
func TestNativeXrayRenderer(t *testing.T) {
	bin := os.Getenv("ONYX_XRAY_BINARY")
	if bin == "" {
		t.Skip("set ONYX_XRAY_BINARY to a verified Xray binary")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("absolute Xray binary required")
	}
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tem := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture.invalid"}, DNSNames: []string{"fixture.invalid"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, tem, tem, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	priv, e := x509.MarshalECPrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}), 0600); e != nil {
		t.Fatal(e)
	}
	reality, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		Name   string
		Users  []Object
		Config XrayRenderConfig
		Xray   Object
		Error  string
	}
	fixture(t, "render.json", &cases)
	for _, c := range cases {
		if c.Error != "" && c.Name != "legacy leastPing bug" {
			continue
		}
		t.Run(c.Name, func(t *testing.T) {
			c.Config.CertFile = cert
			c.Config.KeyFile = key
			if c.Config.Reality != nil {
				c.Config.Reality["private_key"] = base64.RawURLEncoding.EncodeToString(reality.Bytes())
				c.Config.Reality["public_key"] = base64.RawURLEncoding.EncodeToString(reality.PublicKey().Bytes())
			}
			for _, cascade := range c.Config.Cascades {
				if stream, ok := cascade["stream"].(map[string]any); ok {
					if rs, ok := stream["realitySettings"].(map[string]any); ok {
						rs["publicKey"] = base64.RawURLEncoding.EncodeToString(reality.PublicKey().Bytes())
					}
				}
			}
			users := []Object{}
			for _, u := range c.Users {
				if str(u["protocol"]) != "tuic" {
					users = append(users, u)
				}
			}
			cfg, e := RenderXray(c.Config, users)
			if e != nil {
				t.Fatal(e)
			}
			b, e := json.Marshal(cfg)
			if e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(dir, "config.json")
			if e = os.WriteFile(path, b, 0600); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, "run", "-test", "-c", path)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "XRAY_LOCATION_ASSET=" + filepath.Dir(bin), "HOME=" + dir}
			out, e := cmd.CombinedOutput()
			if e != nil {
				t.Fatalf("actual Xray parser rejected rendered config: %v\n%s", e, out)
			}
			t.Logf("actual Xray validation: %s", out)
			// Confirm the original faulty shapes are rejected by the same
			// real binary. Keep this explicit negative evidence distinct
			// from the corrected config's successful validation.
			if c.Name == "mixed" || c.Name == "fixed leastPing" {
				bad, _ := clone(cfg)
				if c.Name == "mixed" {
					legacyIn, _ := array(c.Xray["inbounds"])
					for _, v := range legacyIn {
						inbound, _ := object(v)
						if str(inbound["protocol"]) == "tuic" {
							copy, _ := clone(inbound)
							stream, _ := object(copy["streamSettings"])
							stream["tlsSettings"] = xrayTLS(c.Config)
							rows, _ := array(bad["inbounds"])
							bad["inbounds"] = append(rows, copy)
						}
					}
				} else {
					bad["observatory"] = c.Xray["observatory"]
					routing, _ := object(bad["routing"])
					legacyRouting, _ := object(c.Xray["routing"])
					routing["balancers"] = legacyRouting["balancers"]
				}
				raw, e := json.Marshal(bad)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(path, raw, 0600); e != nil {
					t.Fatal(e)
				}
				negCtx, negCancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer negCancel()
				badCmd := exec.CommandContext(negCtx, bin, "run", "-test", "-c", path)
				badCmd.Env = cmd.Env
				rejection, e := badCmd.CombinedOutput()
				want := "unknown config id: tuic"
				if c.Name == "fixed leastPing" {
					want = "unknown format of a string list"
				}
				if e == nil || !strings.Contains(strings.ToLower(string(rejection)), want) {
					t.Fatalf("expected legacy parser rejection %q, got %v\n%s", want, e, rejection)
				}
				t.Logf("legacy malformed config correctly rejected: %s", rejection)
			}
		})
	}
}

// TestNativeSingBoxTUIC uses only "version" and "check" (no listener start).
// The release's stock binary must reject per-user stats, while an explicitly
// supplied build with with_v2ray_api must accept the same loopback-only config.
func TestNativeSingBoxTUIC(t *testing.T) {
	bin := os.Getenv("ONYX_SINGBOX_BINARY")
	if bin == "" {
		t.Skip("set ONYX_SINGBOX_BINARY to verified release binary")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("absolute sing-box binary required")
	}
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tem := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "fixture.invalid"}, DNSNames: []string{"fixture.invalid"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, tem, tem, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	priv, e := x509.MarshalECPrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}), 0600); e != nil {
		t.Fatal(e)
	}
	users := []Object{{"id": "0123456789abcdef", "protocol": "tuic", "secret": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}
	cfg := XrayRenderConfig{TLSReady: true, CertFile: cert, KeyFile: key}
	path := filepath.Join(dir, "config.json")
	check := func(exe string, c XrayRenderConfig) ([]byte, error) {
		rendered, e := RenderTUIC(c, users)
		if e != nil {
			t.Fatal(e)
		}
		b, e := json.Marshal(rendered)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "check", "-c", path)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir}
		return cmd.CombinedOutput()
	}
	for _, c := range []XrayRenderConfig{cfg, {TLSReady: true, CertFile: cert, KeyFile: key, Bypass: Object{"ipv6": true}, Unbound: true, Routing: Object{"block_torrents": true}}} {
		out, e := check(bin, c)
		if e != nil {
			t.Fatalf("actual sing-box parser rejected TUIC config: %v\n%s", e, out)
		}
		t.Logf("sing-box TUIC configuration OK: %s", out)
	}
	cmd := exec.Command(bin, "version")
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatal(e)
	}
	if VerifyTUICStatsBuild(string(out)) == nil {
		t.Fatal("expected stock official release to lack optional stats tag")
	}
	cfg.TUICStatsAddress = "127.0.0.1:10086"
	out, e = check(bin, cfg)
	if e == nil {
		t.Fatal("stock sing-box unexpectedly accepted stats config")
	}
	t.Logf("stock release correctly rejected optional stats: %s", out)
	if stats := os.Getenv("ONYX_SINGBOX_STATS_BINARY"); stats != "" {
		if !filepath.IsAbs(stats) {
			t.Fatal("absolute stats binary path required")
		}
		version, e := exec.Command(stats, "version").CombinedOutput()
		if e != nil {
			t.Fatal(e)
		}
		if e = VerifyTUICStatsBuild(string(version)); e != nil {
			t.Fatalf("stats build missing features: %v\n%s", e, version)
		}
		out, e = check(stats, cfg)
		if e != nil {
			t.Fatalf("actual stats-enabled sing-box rejected config: %v\n%s", e, out)
		}
		t.Logf("stats-enabled sing-box TUIC+per-user loopback accounting config OK: %s", out)
		// Combined cross-core policy fixture: per-user WARP and cascade,
		// IPv4-domain/direct/torrent priority plus leastPing catch-all.
		users = append(users, Object{"id": "1111222233334444", "protocol": "tuic", "secret": "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"})
		cfg.Path = "/vless-0123456789abcdef01234567"
		cfg.TUICManagedExternally = true
		cfg.TUICBridgeKey = make([]byte, 32)
		cfg.TUICBridgeOccupied = []int{10087}
		cfg.Bypass = Object{"ipv6": true, "least_ping": true}
		cfg.Unbound = true
		cfg.Routing = Object{"block_torrents": true, "direct_ips": []string{"geoip:private"}, "direct_domains": []string{"domain:direct.example.test"}, "ipv4_domains": []string{"domain:ipv4.example.test"}}
		cfg.Warp = Object{"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "users": []string{"0123456789abcdef"}}
		cfg.Cascades = []Object{
			{"id": "aaaaaaaaaaaaaaaa", "enabled": true, "mode": "users", "users": []string{"1111222233334444"}, "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeee0001", "address": "cascade-one.example.test", "port": 443, "network": "xhttp", "security": "tls", "stream": Object{"xhttpSettings": Object{"path": "/vless-example"}}},
			{"id": "bbbbbbbbbbbbbbbb", "enabled": true, "mode": "all", "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeee0002", "address": "cascade-two.example.test", "port": 443, "network": "tcp", "security": "tls"},
		}
		out, e = check(stats, cfg)
		if e != nil {
			t.Fatalf("actual sing-box parser rejected authenticated VLESS/XUDP bridge: %v\n%s", e, out)
		}
		t.Logf("sing-box TUIC per-user XUDP bridge config OK: %s", out)
		if xray := os.Getenv("ONYX_XRAY_BINARY"); xray != "" {
			if !filepath.IsAbs(xray) {
				t.Fatal("absolute Xray binary required")
			}
			rendered, e := RenderXray(cfg, users)
			if e != nil {
				t.Fatal(e)
			}
			bytes, e := json.Marshal(rendered)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(path, bytes, 0600); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, xray, "run", "-test", "-c", path)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "XRAY_LOCATION_ASSET=" + filepath.Dir(xray), "HOME=" + dir}
			out, e = cmd.CombinedOutput()
			if e != nil {
				t.Fatalf("actual Xray parser rejected authenticated VLESS/XUDP bridge: %v\n%s", e, out)
			}
			t.Logf("Xray authenticated loopback VLESS bridge config OK: %s", out)
		}
	}
}
