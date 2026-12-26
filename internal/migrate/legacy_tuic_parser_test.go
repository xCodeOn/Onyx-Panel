package migrate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Optional actual parser checks only. The old baseline's unsupported TUIC
// inbound must fail; the pure conversion's new Xray and separate TUIC configs
// must parse. Ephemeral cert paths alter fixture copies only, no listeners.
func TestLegacyTUICConversionRealParsers(t *testing.T) {
	xray, sing := os.Getenv("ONYX_XRAY_BINARY"), os.Getenv("ONYX_SINGBOX_STATS_BINARY")
	if xray == "" || sing == "" {
		t.Skip("explicit verified core binary paths required")
	}
	for _, b := range []struct{ path, digest string }{{xray, "64d46afb80adea1bf97a0d467e83f4a9ac1ebd0995891e84bca3f1a1d1affb1d"}, {sing, "246503022bed5a665c77ba3be3450ee400a85aa3503e68077e0c5bce84e1c919"}} {
		if !filepath.IsAbs(b.path) {
			t.Fatal("absolute fixture path required")
		}
		raw, e := os.ReadFile(b.path)
		if e != nil || hash(raw) != b.digest {
			t.Fatal("unexpected parser fixture binary digest")
		}
	}
	i := conversionFixture(t, true, true)
	p, e := PlanLegacyTUICConversion(i)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tem := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "fixture.invalid"}, DNSNames: []string{"fixture.invalid"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, e := x509.CreateCertificate(rand.Reader, tem, tem, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	priv, e := x509.MarshalECPrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if e = os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}), 0600); e != nil {
		t.Fatal(e)
	}
	tdoc, e := preflightObject(p.NewTUIC)
	if e != nil {
		t.Fatal(e)
	}
	in, e := preflightRows(tdoc["inbounds"])
	if e != nil || len(in) != 1 {
		t.Fatal("invalid candidate")
	}
	tls := in[0]["tls"].(map[string]any)
	tls["certificate_path"] = cert
	tls["key_path"] = key
	newTUIC, e := nativeJSONBytes(tdoc)
	if e != nil {
		t.Fatal(e)
	}
	write := func(n string, b []byte) string {
		f := filepath.Join(dir, n+".json")
		if e = os.WriteFile(f, b, 0600); e != nil {
			t.Fatal(e)
		}
		return f
	}
	oldDoc, e := preflightObject(i.Xray)
	if e != nil {
		t.Fatal(e)
	}
	oldRows, e := preflightRows(oldDoc["inbounds"])
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range oldRows {
		if r["tag"] == "tuic5" {
			oldTLS := r["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
			cs, e := preflightRows(oldTLS["certificates"])
			if e != nil || len(cs) != 1 {
				t.Fatal("wrong legacy certificate fixture")
			}
			cs[0]["certificateFile"] = cert
			cs[0]["keyFile"] = key
		}
	}
	oldBytes, e := nativeJSONBytes(oldDoc)
	if e != nil {
		t.Fatal(e)
	}
	old, newX, newT := write("legacy", oldBytes), write("native-xray", p.NewXray), write("native-tuic", newTUIC)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	run := func(b string, args ...string) ([]byte, error) {
		c := exec.CommandContext(ctx, b, args...)
		c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "XRAY_LOCATION_ASSET=" + filepath.Dir(xray)}
		return c.CombinedOutput()
	}
	if out, e := run(xray, "run", "-test", "-c", old); e == nil || !strings.Contains(string(out), "unknown config id: tuic") {
		t.Fatalf("legacy TUIC unexpectedly parsed: %s", out)
	} else {
		t.Logf("legacy parser rejected: %s", out)
	}
	if out, e := run(xray, "run", "-test", "-c", newX); e != nil {
		t.Fatalf("converted Xray rejected: %s", out)
	} else {
		t.Log("converted Xray parser passed")
	}
	if out, e := run(sing, "check", "-c", newT); e != nil {
		t.Fatalf("converted TUIC rejected: %s", out)
	} else {
		t.Log("converted sing-box parser passed")
	}
}
