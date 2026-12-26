package app

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type networkRoundTrip func(*http.Request) (*http.Response, error)

func (f networkRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type tunnelFixture func(context.Context, NetworkTunnelRequest) (NetworkTunnelReceipt, error)

func (f tunnelFixture) ProbeTunnel(c context.Context, r NetworkTunnelRequest) (NetworkTunnelReceipt, error) {
	return f(c, r)
}
func fixturePublicDNS(_ context.Context, _ string) ([]net.IP, error) {
	return []net.IP{net.ParseIP("8.8.8.8")}, nil
}

func TestRealityMaskPinnedTLS(t *testing.T) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mask.example.test"}, DNSNames: []string{"mask.example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	raw, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	priv, e := x509.MarshalECPrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}))
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	ca, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	pool.AddCert(ca)
	calls := 0
	h2 := true
	p := NativeNetworkProber{Resolver: fixturePublicDNS, RootCAs: pool, AllowExternalProbe: true, DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
		calls++
		if network != "tcp" || address != "8.8.8.8:443" {
			t.Fatalf("dial not pinned: %s %s", network, address)
		}
		client, server := net.Pipe()
		alpn := []string{"h2"}
		if !h2 {
			alpn = nil
		}
		go func() {
			defer server.Close()
			s := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}, NextProtos: alpn})
			_ = s.Handshake()
		}()
		return client, nil
	}}
	r, e := p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "reality-mask", Destination: "mask.example.test:443"})
	if e != nil || !store.Boolean(r["ok"]) {
		t.Fatalf("mask probe failed %v", e)
	}
	h2 = false
	if _, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "reality-mask", Destination: "mask.example.test:443"}); e == nil {
		t.Fatal("missing HTTP/2 accepted")
	}
	p.Resolver = func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("127.0.0.1")}, nil
	}
	if _, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "reality-mask", Destination: "mask.example.test:443"}); e == nil || calls != 2 {
		t.Fatal("mixed DNS private response accepted")
	}
	p.AllowExternalProbe = false
	if _, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "reality-mask", Destination: "mask.example.test:443"}); e == nil {
		t.Fatal("disabled probe accepted")
	}
}

func TestWARPRegistrationWireAndSafety(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var request store.Document
	calls := 0
	privateEndpoint := false
	redirect := false
	p := NativeNetworkProber{AllowWARPRegistration: true, Resolver: fixturePublicDNS, Now: func() time.Time { return now }, HTTPTransport: networkRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != warpRegistrationURL || r.Header.Get("User-Agent") != "okhttp/3.12.1" {
			t.Fatal("registration wire mismatch")
		}
		if e := json.NewDecoder(r.Body).Decode(&request); e != nil {
			t.Fatal(e)
		}
		endpoint := "engage.cloudflareclient.com:2408"
		if privateEndpoint {
			endpoint = "127.0.0.1:2408"
		}
		body := "{\"config\":{\"interface\":{\"addresses\":{\"v4\":\"172.16.0.2/32\"}},\"peers\":[{\"public_key\":\"" + networkWarpPeer + "\",\"endpoint\":{\"host\":\"" + endpoint + "\"}}],\"client_id\":\"AQID\"}}"
		code := 200
		head := http.Header{}
		if redirect {
			code = 302
			head.Set("Location", "https://private.example.test/leak")
		}
		return &http.Response{StatusCode: code, Header: head, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	result, e := p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "warp-register"})
	if e != nil {
		t.Fatal(e)
	}
	state := store.Object(result["state"])
	raw, e := base64.StdEncoding.DecodeString(networkStr(state["private_key"]))
	if e != nil {
		t.Fatal(e)
	}
	priv, e := ecdh.X25519().NewPrivateKey(raw)
	if e != nil {
		t.Fatal(e)
	}
	if base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()) != networkStr(request["key"]) || request["tos"] != "2023-11-14T22:13:20.000Z" || len(networkStr(request["serial_number"])) != 32 {
		t.Fatal("registration credentials/timestamp mismatch")
	}
	if _, ok := request["private_key"]; ok {
		t.Fatal("private key sent to registration provider")
	}
	reserved, ok := state["reserved"].([]int)
	if !ok || len(reserved) != 3 || reserved[0] != 1 || reserved[2] != 3 {
		t.Fatal("invalid reserved bytes")
	}
	privateEndpoint = true
	if _, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "warp-register"}); e == nil {
		t.Fatal("private WARP endpoint accepted")
	}
	privateEndpoint = false
	redirect = true
	if _, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "warp-register"}); e == nil || calls != 3 {
		t.Fatal("redirect followed")
	}
	p.AllowWARPRegistration = false
	if _, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "warp-register"}); e == nil || calls != 3 {
		t.Fatal("registration not gated")
	}
}
func TestNetworkTunnelProbePolicy(t *testing.T) {
	calls := 0
	var captured NetworkTunnelRequest
	p := NativeNetworkProber{AllowExternalProbe: true, Resolver: fixturePublicDNS, Tunnel: tunnelFixture(func(_ context.Context, r NetworkTunnelRequest) (NetworkTunnelReceipt, error) {
		calls++
		captured = r
		receipt := NetworkTunnelReceipt{Status: 200, Duration: 2 * time.Second, Body: []byte("8.8.4.4"), Bytes: 7}
		if r.Kind == "cascade-ping" {
			receipt.Status = 204
			receipt.Body = nil
			receipt.Bytes = 0
		}
		if r.Kind == "cascade-speed" {
			receipt.Bytes = 15_000_000
		}
		return receipt, nil
	})}
	cascade := store.Document{"address": "cascade.example.test", "port": 443, "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "network": "xhttp", "security": "tls", "stream": store.Document{"xhttpSettings": store.Document{"path": "/vless-fixture"}, "tlsSettings": store.Document{"serverName": "cascade.example.test"}}}
	r, e := p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "cascade-ping", Record: cascade})
	if e != nil || store.Integer(r["ms"]) != 2000 || captured.URL != networkPingURL {
		t.Fatal("cascade probe failed")
	}
	rows := store.Object(captured.Outbound["settings"])["vnext"].([]store.Document)
	if rows[0]["address"] != "8.8.8.8" {
		t.Fatal("cascade address not pinned")
	}
	if e = validateProbeRequest(captured); e != nil {
		t.Fatal(e)
	}
	r, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "cascade-speed", Record: cascade})
	if e != nil || store.Integer(r["mbps"]) != 60 {
		t.Fatal("speed receipt failed")
	}
	cascade["stream"] = store.Document{"sockopt": store.Document{"dialerProxy": "evil"}}
	if _, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "cascade-ping", Record: cascade}); e == nil || calls != 2 {
		t.Fatal("unsafe stream settings passed")
	}
	cascade["stream"] = store.Document{}
	cascade["address"] = "127.0.0.1"
	if _, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "cascade-ping", Record: cascade}); e == nil {
		t.Fatal("local upstream accepted")
	}
	warp := store.Document{"private_key": strings.Repeat("A", 43) + "=", "endpoint": "engage.cloudflareclient.com:2408"}
	r, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "warp-test", Record: warp})
	if e != nil || r["exit_ip"] != "8.8.4.4" {
		t.Fatal("WARP probe failed")
	}
	if e = validateProbeRequest(captured); e != nil {
		t.Fatal(e)
	}
	state, e := protocols.RealityNewState(2053, "mask.example.test:443", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	r, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "reality-selftest", Record: state, ClientSecret: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"})
	if e != nil || r["exit_ip"] != "8.8.4.4" {
		t.Fatal("Reality selftest failed")
	}
	if e = validateProbeRequest(captured); e != nil {
		t.Fatal(e)
	}
	captured.URL = "https://127.0.0.1"
	if e = validateProbeRequest(captured); e == nil {
		t.Fatal("arbitrary probe URL accepted")
	}
	p.Tunnel = tunnelFixture(func(context.Context, NetworkTunnelRequest) (NetworkTunnelReceipt, error) {
		return NetworkTunnelReceipt{}, errors.New("SECRET")
	})
	if _, e = p.ProbeNetwork(context.Background(), NetworkProbe{Kind: "warp-test", Record: warp}); e == nil || strings.Contains(e.Error(), "SECRET") {
		t.Fatal("probe error exposed secret")
	}
}
