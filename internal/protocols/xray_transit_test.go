package protocols

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Actual XHTTP/VLESS local relay, opt-in and isolated from real host network.
// This does not start a system service or exercise external destinations.
func TestNativeXrayLocalTransit(t *testing.T)     { testNativeXrayLocalTransit(t, false) }
func TestNativeHysteriaLocalTransit(t *testing.T) { testNativeXrayLocalTransit(t, true) }
func testNativeXrayLocalTransit(t *testing.T, hysteria bool) {
	if os.Getenv("ONYX_XRAY_LOCAL_TRANSIT") != "1" {
		t.Skip("requires explicit isolated-network fixture opt-in")
	}
	parent := os.Getenv("ONYX_XRAY_NETNS_PARENT")
	current, e := os.Readlink("/proc/self/ns/net")
	if e != nil || parent == "" || current == parent {
		t.Fatal("isolated network namespace required")
	}
	b, e := os.ReadFile("/proc/net/dev")
	if e != nil {
		t.Fatal(e)
	}
	names := []string{}
	for _, line := range strings.Split(string(b), "\n") {
		if n, _, ok := strings.Cut(line, ":"); ok {
			names = append(names, strings.TrimSpace(n))
		}
	}
	if len(names) != 1 || names[0] != "lo" {
		t.Fatal("fixture namespace must contain only loopback")
	}
	b, e = os.ReadFile("/proc/net/route")
	if e != nil {
		t.Fatal(e)
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] != "Iface" && f[0] != "lo" {
			t.Fatal("non-loopback route in test namespace")
		}
	}
	xray := os.Getenv("ONYX_XRAY_BINARY")
	if !filepath.IsAbs(xray) {
		t.Fatal("verified absolute Xray path required")
	}
	f, e := os.Open(xray)
	if e != nil {
		t.Fatal(e)
	}
	h := sha256.New()
	_, e = io.Copy(h, io.LimitReader(f, 128<<20))
	f.Close()
	if e != nil || hex.EncodeToString(h.Sum(nil)) != "64d46afb80adea1bf97a0d467e83f4a9ac1ebd0995891e84bca3f1a1d1affb1d" {
		t.Fatal("unexpected Xray fixture digest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	label := "VLESS/XHTTP"
	if hysteria {
		label = "Hysteria2"
	}
	echo, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	echoPort := echo.Addr().(*net.TCPAddr).Port
	udpPort := 0
	var udpHits atomic.Int32
	if hysteria {
		listener, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		defer listener.Close()
		udpPort = listener.LocalAddr().(*net.UDPAddr).Port
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, e := listener.ReadFromUDP(buf)
				if e != nil {
					return
				}
				udpHits.Add(1)
				_, _ = listener.WriteToUDP(buf[:n], addr)
			}
		}()
	}

	var hits atomic.Int32
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "onyx-xhttp-fixture-echo")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	})}
	go server.Serve(echo)
	defer server.Close()
	ports := map[int]bool{echoPort: true, udpPort: true}
	port := func() int {
		for {
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			p := l.Addr().(*net.TCPAddr).Port
			l.Close()
			if !ports[p] {
				ports[p] = true
				return p
			}
		}
	}
	vlessPort, apiPort, goodPort, badPort := port(), port(), port(), port()
	addr := func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }
	id, uuid, wrong := "0123456789abcdef", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"
	path := "/vless-0123456789abcdef01234567"
	render := XrayRenderConfig{Path: path, VLESSPort: vlessPort, APIAddress: addr(apiPort)}
	protocol := "vless"
	pin := ""
	if hysteria {
		protocol = "hysteria"
		l, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		vlessPort = l.LocalAddr().(*net.UDPAddr).Port
		l.Close()
		render.HysteriaPort = vlessPort
		render.TLSReady = true
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		now := time.Now()
		tem := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "fixture.invalid"}, DNSNames: []string{"fixture.invalid"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
		raw, e := x509.CreateCertificate(rand.Reader, tem, tem, &k.PublicKey, k)
		if e != nil {
			t.Fatal(e)
		}
		priv, e := x509.MarshalECPrivateKey(k)
		if e != nil {
			t.Fatal(e)
		}
		render.CertFile = filepath.Join(dir, "cert.pem")
		render.KeyFile = filepath.Join(dir, "key.pem")
		if e = os.WriteFile(render.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(render.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: priv}), 0600); e != nil {
			t.Fatal(e)
		}
		sum := sha256.Sum256(raw)
		pin = hex.EncodeToString(sum[:])
	}
	cfg, e := RenderXray(render, []Object{{"id": id, "protocol": protocol, "secret": uuid, "enabled": true}})
	if e != nil {
		t.Fatal(e)
	}
	if hysteria {
		ins, _ := array(cfg["inbounds"])
		for _, v := range ins {
			in, _ := object(v)
			in["listen"] = "127.0.0.1"
		}
	}
	// Xray 26.7.28 intentionally blocks private target egress by default.
	// Use a single test-only allowance for this exact loopback echo port and
	// explicitly block every other destination. Never modify production render.
	rows, _ := array(cfg["outbounds"])
	direct, _ := object(rows[0])
	rules := []Object{{"action": "allow", "network": "tcp", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprint(echoPort)}}
	if hysteria {
		rules = append(rules, Object{"action": "allow", "network": "udp", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprint(udpPort)})
	}
	rules = append(rules, Object{"action": "block"})
	direct["settings"] = Object{"finalRules": rules}
	client := func(p int, credential string) Object {
		if hysteria {
			return Object{"log": Object{"loglevel": "warning"}, "inbounds": []Object{{"listen": "127.0.0.1", "port": p, "protocol": "socks", "settings": Object{"auth": "noauth", "udp": true}}}, "outbounds": []Object{{"tag": "to-onyx", "protocol": "hysteria", "settings": Object{"version": 2, "address": "127.0.0.1", "port": vlessPort}, "streamSettings": Object{"network": "hysteria", "security": "tls", "tlsSettings": Object{"serverName": "fixture.invalid", "pinnedPeerCertSha256": pin, "alpn": []string{"h3"}}, "hysteriaSettings": Object{"version": 2, "auth": credential}}}}}
		}
		return Object{"log": Object{"loglevel": "warning"}, "inbounds": []Object{{"listen": "127.0.0.1", "port": p, "protocol": "socks", "settings": Object{"auth": "noauth", "udp": false}}}, "outbounds": []Object{{"tag": "to-onyx", "protocol": "vless", "settings": Object{"vnext": []Object{{"address": "127.0.0.1", "port": vlessPort, "users": []Object{{"id": credential, "encryption": "none"}}}}}, "streamSettings": Object{"network": "xhttp", "security": "none", "xhttpSettings": Object{"path": path, "mode": "auto"}}}}}
	}
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "XRAY_LOCATION_ASSET=" + filepath.Dir(xray)}
	logs := []string{}
	start := func(name string, d Object) {
		raw, e := json.Marshal(d)
		if e != nil {
			t.Fatal(e)
		}
		config := filepath.Join(dir, name+".json")
		if e = os.WriteFile(config, raw, 0600); e != nil {
			t.Fatal(e)
		}
		logPath := filepath.Join(dir, name+".log")
		lf, e := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		logs = append(logs, logPath)
		cmd := exec.CommandContext(ctx, xray, "run", "-c", config)
		cmd.Env = env
		cmd.Stdout = lf
		cmd.Stderr = lf
		if e = cmd.Start(); e != nil {
			lf.Close()
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = lf.Close() })
	}
	dump := func() {
		for _, p := range logs {
			b, _ := os.ReadFile(p)
			if len(b) > 4096 {
				b = b[len(b)-4096:]
			}
			t.Logf("%s: %s", filepath.Base(p), b)
		}
	}
	wait := func(p int) {
		for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			c, e := net.DialTimeout("tcp4", addr(p), 150*time.Millisecond)
			if e == nil {
				c.Close()
				return
			}
		}
		dump()
		t.Fatal("fixture listener did not start")
	}
	start("server", cfg)
	wait(apiPort)
	if !hysteria {
		wait(vlessPort)
	}
	start("good", client(goodPort, uuid))
	wait(goodPort)
	start("bad", client(badPort, wrong))
	wait(badPort)
	req, _ := http.NewRequest("GET", "http://"+addr(echoPort)+"/echo", nil)
	req.Close = true
	conn, e := fixtureSocks(addr(goodPort), 1, echoPort)
	if e != nil {
		dump()
		t.Fatal(e)
	}
	if e = req.Write(conn); e != nil {
		conn.Close()
		t.Fatal(e)
	}
	resp, e := http.ReadResponse(bufio.NewReader(conn), req)
	if e != nil {
		conn.Close()
		dump()
		t.Fatalf("HTTP read failed, echo hits=%d: %v", hits.Load(), e)
	}
	body, e := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	conn.Close()
	if e != nil || resp.StatusCode != 200 || string(body) != "onyx-xhttp-fixture-echo" || hits.Load() != 1 {
		dump()
		t.Fatal("valid XHTTP relay did not deliver exact echo")
	}
	t.Log("actual native renderer " + label + " TCP echo passed")
	if hysteria {
		assoc, e := fixtureSocksAssociation(addr(goodPort))
		if e != nil {
			dump()
			t.Fatal(e)
		}
		defer assoc.control.Close()
		udp, e := net.DialUDP("udp4", nil, assoc.relay)
		if e != nil {
			t.Fatal(e)
		}
		defer udp.Close()
		udp.SetDeadline(time.Now().Add(5 * time.Second))
		packet := []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(packet[8:], uint16(udpPort))
		payload := []byte("onyx-hysteria-udp-fixture")
		packet = append(packet, payload...)
		if _, e = udp.Write(packet); e != nil {
			t.Fatal(e)
		}
		buf := make([]byte, 2048)
		n, e := udp.Read(buf)
		if e != nil || n < 10 || buf[3] != 1 || !bytes.Equal(buf[10:n], payload) || udpHits.Load() != 1 {
			dump()
			t.Fatalf("Hysteria2 UDP relay mismatch: %v", e)
		}
		t.Log("actual native renderer Hysteria2 UDP echo passed")
	}

	bad, e := fixtureSocks(addr(badPort), 1, echoPort)
	if e == nil {
		bad.SetDeadline(time.Now().Add(2 * time.Second))
		_ = req.Write(bad)
		r, e := http.ReadResponse(bufio.NewReader(bad), req)
		if e == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				bad.Close()
				dump()
				t.Fatal("incorrect " + label + " credential accepted")
			}
		}
		bad.Close()
	}
	if hits.Load() != 1 {
		dump()
		t.Fatal("incorrect credentials reached echo")
	}
	t.Log("incorrect " + label + " credential rejected")
	var output []byte
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		cmd := exec.CommandContext(ctx, xray, "api", "statsquery", "--server="+addr(apiPort))
		cmd.Env = env
		output, e = cmd.Output()
		if e != nil {
			continue
		}
		var stats struct {
			Stat []struct {
				Name  string
				Value int64
			}
		}
		if json.Unmarshal(output, &stats) != nil {
			continue
		}
		up, down := int64(0), int64(0)
		for _, v := range stats.Stat {
			switch v.Name {
			case "user>>>panel:" + id + ">>>traffic>>>uplink":
				up = v.Value
			case "user>>>panel:" + id + ">>>traffic>>>downlink":
				down = v.Value
			}
		}
		if up > 0 && down > 0 {
			t.Logf("actual Xray per-user traffic counters up=%d down=%d", up, down)
			return
		}
	}
	dump()
	t.Fatalf("actual Xray user counters not observed; output %s", output)
}
