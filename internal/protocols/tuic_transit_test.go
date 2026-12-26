package protocols

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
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

// TestNativeTUICLocalTransit is opt-in and refuses to start any process unless
// its Linux network namespace is distinct from the explicitly provided parent
// and contains no interface except loopback. All fixture binds and destinations
// are numeric IPv4 loopback; no resolver or external network is used.
func TestNativeTUICLocalTransit(t *testing.T) {
	if os.Getenv("ONYX_TUIC_LOCAL_TRANSIT") != "1" {
		t.Skip("requires explicit isolated-network fixture opt-in")
	}
	parent := os.Getenv("ONYX_TUIC_NETNS_PARENT")
	current, e := os.Readlink("/proc/self/ns/net")
	if e != nil || parent == "" || parent == current {
		t.Fatal("isolated network namespace required")
	}
	dev, e := os.ReadFile("/proc/net/dev")
	if e != nil {
		t.Fatal(e)
	}
	names := []string{}
	for _, line := range strings.Split(string(dev), "\n") {
		if name, _, ok := strings.Cut(line, ":"); ok {
			names = append(names, strings.TrimSpace(name))
		}
	}
	if len(names) != 1 || names[0] != "lo" {
		t.Fatal("fixture namespace must contain only loopback")
	}
	routes, e := os.ReadFile("/proc/net/route")
	if e != nil {
		t.Fatal(e)
	}
	for _, line := range strings.Split(string(routes), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] != "Iface" && fields[0] != "lo" {
			t.Fatal("non-loopback route in test namespace")
		}
	}

	xray, sing := os.Getenv("ONYX_XRAY_BINARY"), os.Getenv("ONYX_SINGBOX_STATS_BINARY")
	if !filepath.IsAbs(xray) || !filepath.IsAbs(sing) {
		t.Fatal("verified absolute core binary paths required")
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	tem := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "fixture.invalid"}, DNSNames: []string{"fixture.invalid"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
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

	httpListener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer httpListener.Close()
	httpPort := httpListener.Addr().(*net.TCPAddr).Port
	var httpHits atomic.Int32
	web := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { httpHits.Add(1); fmt.Fprint(w, "onyx-local-http-echo") })}
	go web.Serve(httpListener)
	defer web.Close()
	udpListener, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	defer udpListener.Close()
	udpPort := udpListener.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, e := udpListener.ReadFromUDP(buf)
			if e != nil {
				return
			}
			_, _ = udpListener.WriteToUDP(buf[:n], addr)
		}
	}()
	// The namespace is exclusively this test; reserve distinct ephemeral ports
	// to avoid unrelated user-space processes. The private bridge uses its own
	// reserved range.
	used := map[int]bool{httpPort: true, udpPort: true}
	tcpPort := func() int {
		for {
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			p := l.Addr().(*net.TCPAddr).Port
			l.Close()
			if !used[p] {
				used[p] = true
				return p
			}
		}
	}
	quicPort := func() int {
		for {
			l, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if e != nil {
				t.Fatal(e)
			}
			p := l.LocalAddr().(*net.UDPAddr).Port
			l.Close()
			if !used[p] {
				used[p] = true
				return p
			}
		}
	}
	apiPort, statsPort, socksPort, badSocksPort := tcpPort(), tcpPort(), tcpPort(), tcpPort()
	tuicPort := quicPort()
	addr := func(p int) string { return fmt.Sprintf("127.0.0.1:%d", p) }
	id := "0123456789abcdef"
	secret := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	users := []Object{{"id": id, "protocol": "tuic", "secret": secret, "enabled": true}}
	bridgeKey := make([]byte, 32)
	if _, e = rand.Read(bridgeKey); e != nil {
		t.Fatal(e)
	}
	cfg := XrayRenderConfig{Path: "/vless-0123456789abcdef01234567", TLSReady: true, CertFile: cert, KeyFile: key, TUICPort: tuicPort, APIAddress: addr(apiPort), TUICManagedExternally: true, TUICStatsAddress: addr(statsPort), TUICBridgeKey: bridgeKey, TUICBridgeOccupied: []int{}}
	xr, e := RenderXray(cfg, users)
	if e != nil {
		t.Fatal(e)
	}
	sb, e := RenderTUIC(cfg, users)
	if e != nil {
		t.Fatal(e)
	}
	rows, _ := array(sb["inbounds"])
	safeInbound, _ := object(rows[0])
	safeInbound["listen"] = "127.0.0.1"
	// This offline test namespace has no default route/interface. The exact
	// sing-box version pauses networking when no default interface exists;
	// explicitly bind only the lab route to its sole loopback interface.
	safeRoute, _ := object(sb["route"])
	safeRoute["default_interface"] = "lo"
	// Xray's real freedom outbound blocks private targets by default. Allow
	// only this test's exact local TCP/UDP echo ports and reject all else.
	// Keep production render output and its default egress policy unchanged.
	xrayOuts, _ := array(xr["outbounds"])
	xrayDirect, _ := object(xrayOuts[0])
	xrayDirect["settings"] = Object{"finalRules": []Object{
		{"action": "allow", "network": "tcp", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprint(httpPort)},
		{"action": "allow", "network": "udp", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprint(udpPort)},
		{"action": "block"},
	}}
	write := func(name string, d Object) string {
		b, e := json.Marshal(d)
		if e != nil {
			t.Fatal(e)
		}
		path := filepath.Join(dir, name+".json")
		if e = os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	xrFile, sbFile := write("xray", xr), write("sing-box", sb)
	client := func(port int, password string) Object {
		return Object{
			"log":       Object{"level": "warn"},
			"inbounds":  []Object{{"type": "socks", "tag": "local", "listen": "127.0.0.1", "listen_port": port}},
			"outbounds": []Object{{"type": "tuic", "tag": "tuic-out", "server": "127.0.0.1", "server_port": tuicPort, "uuid": secret, "password": password, "congestion_control": "bbr", "tls": Object{"enabled": true, "server_name": "fixture.invalid", "certificate_path": cert, "alpn": []string{"h3"}}}},
			"route":     Object{"final": "tuic-out", "default_interface": "lo"},
		}
	}
	goodFile, badFile := write("good-client", client(socksPort, secret)), write("bad-client", client(badSocksPort, "incorrect-fixture-password"))
	var logs []string
	start := func(name, exe string, args ...string) {
		path := filepath.Join(dir, name+".log")
		f, e := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "XRAY_LOCATION_ASSET=" + filepath.Dir(xray)}
		cmd.Stdout = f
		cmd.Stderr = f
		if e = cmd.Start(); e != nil {
			f.Close()
			t.Fatal(e)
		}
		logs = append(logs, path)
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
			_ = f.Close()
		})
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
	waitTCP := func(port int) {
		end := time.Now().Add(5 * time.Second)
		for time.Now().Before(end) {
			conn, e := net.DialTimeout("tcp", addr(port), 150*time.Millisecond)
			if e == nil {
				conn.Close()
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		dump()
		t.Fatalf("fixture listener %d did not start", port)
	}
	start("xray", xray, "run", "-c", xrFile)
	waitTCP(apiPort)
	start("sing-box", sing, "run", "-c", sbFile)
	waitTCP(statsPort)
	start("good-client", sing, "run", "-c", goodFile)
	waitTCP(socksPort)
	start("bad-client", sing, "run", "-c", badFile)
	waitTCP(badSocksPort)

	// Local TCP transit through a real TUIC session and VLESS bridge.
	tcp, e := fixtureSocks(addr(socksPort), 1, httpPort)
	if e != nil {
		dump()
		t.Fatal(e)
	}
	req, _ := http.NewRequest("GET", "http://"+addr(httpPort)+"/echo", nil)
	req.Close = true
	if e = req.Write(tcp); e != nil {
		tcp.Close()
		t.Fatal(e)
	}
	resp, e := http.ReadResponse(bufio.NewReader(tcp), req)
	if e != nil {
		tcp.Close()
		dump()
		t.Fatal(e)
	}
	body, e := io.ReadAll(resp.Body)
	resp.Body.Close()
	tcp.Close()
	if e != nil || resp.StatusCode != 200 || string(body) != "onyx-local-http-echo" {
		dump()
		t.Fatalf("TCP transit response %d %q %v", resp.StatusCode, body, e)
	}
	t.Log("TCP HTTP echo passed through TUIC and private VLESS bridge")

	// Local UDP transit through a real SOCKS UDP association and XUDP bridge.
	assoc, e := fixtureSocksAssociation(addr(socksPort))
	if e != nil {
		dump()
		t.Fatal(e)
	}
	defer assoc.control.Close()
	udp, e := net.DialUDP("udp4", nil, assoc.relay)
	if e != nil {
		t.Fatal(e)
	}
	udp.SetDeadline(time.Now().Add(5 * time.Second))
	packet := []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(packet[8:], uint16(udpPort))
	payload := []byte("onyx-local-udp-echo")
	packet = append(packet, payload...)
	if _, e = udp.Write(packet); e != nil {
		udp.Close()
		t.Fatal(e)
	}
	rbuf := make([]byte, 2048)
	n, e := udp.Read(rbuf)
	udp.Close()
	if e != nil {
		dump()
		t.Fatalf("UDP transit failed: %v", e)
	}
	if n < 10 || rbuf[3] != 1 || !bytes.Equal(rbuf[10:n], payload) {
		dump()
		t.Fatalf("UDP transit response mismatch: %x", rbuf[:n])
	}
	t.Log("UDP datagram echo passed through TUIC and XUDP bridge")

	// Incorrect TUIC credentials cannot produce a local HTTP hit.
	before := httpHits.Load()
	rejected, e := fixtureSocks(addr(badSocksPort), 1, httpPort)
	if e == nil {
		rejected.SetDeadline(time.Now().Add(3 * time.Second))
		_ = req.Write(rejected)
		invalidResp, e2 := http.ReadResponse(bufio.NewReader(rejected), req)
		if e2 == nil {
			invalidResp.Body.Close()
		}
		rejected.Close()
		if e2 == nil && invalidResp.StatusCode == 200 {
			dump()
			t.Fatal("incorrect TUIC credentials accepted")
		}
	}
	if httpHits.Load() != before {
		dump()
		t.Fatal("incorrect credentials reached HTTP echo")
	}
	t.Log("incorrect TUIC credentials rejected")

	// Actual sing-box per-user gRPC traffic counters. Xray's bridge-only level
	// must not emit a duplicate user counter for the same public identity.
	stats, e := QueryTUICStats(ctx, addr(statsPort), users)
	if e != nil {
		dump()
		t.Fatal(e)
	}
	entry, _ := object(stats[id])
	up, _ := integer(entry["up"])
	down, _ := integer(entry["down"])
	if up <= 0 || down <= 0 {
		dump()
		t.Fatalf("missing actual per-user TUIC counters: %v", stats)
	}
	t.Logf("sing-box real per-user counters: up=%d down=%d", up, down)
	cmd := exec.CommandContext(ctx, xray, "api", "statsquery", "--server="+addr(apiPort))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "XRAY_LOCATION_ASSET=" + filepath.Dir(xray)}
	out, e := cmd.CombinedOutput()
	if e != nil {
		dump()
		t.Fatalf("Xray statsquery failed: %v %s", e, out)
	}
	if strings.Contains(string(out), "user>>>panel:"+id+">>>traffic>>>") {
		dump()
		t.Fatal("Xray counted the same bridge user twice")
	}
	if !strings.Contains(string(out), "inbound>>>tuic-bridge>>>traffic>>>") {
		dump()
		t.Fatal("Xray bridge inbound did not record transit")
	}
	t.Log("Xray bridge inbound traffic recorded with no duplicate per-user counters")
}

type fixtureAssociation struct {
	control net.Conn
	relay   *net.UDPAddr
}

func fixtureSocks(addr string, command byte, port int) (net.Conn, error) {
	conn, _, e := fixtureSocksCommand(addr, command, port)
	return conn, e
}
func fixtureSocksAssociation(addr string) (fixtureAssociation, error) {
	conn, reply, e := fixtureSocksCommand(addr, 3, 0)
	if e != nil {
		return fixtureAssociation{}, e
	}
	if reply.IP.IsUnspecified() {
		reply.IP = net.IPv4(127, 0, 0, 1)
	}
	if !reply.IP.IsLoopback() {
		conn.Close()
		return fixtureAssociation{}, fmt.Errorf("non-loopback relay rejected")
	}
	return fixtureAssociation{conn, reply}, nil
}
func fixtureSocksCommand(addr string, command byte, port int) (net.Conn, *net.UDPAddr, error) {
	c, e := net.DialTimeout("tcp4", addr, 3*time.Second)
	if e != nil {
		return nil, nil, e
	}
	fail := func(e error) (net.Conn, *net.UDPAddr, error) { c.Close(); return nil, nil, e }
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = c.Write([]byte{5, 1, 0}); e != nil {
		return fail(e)
	}
	receive := make([]byte, 2)
	if _, e = io.ReadFull(c, receive); e != nil {
		return fail(e)
	}
	if !bytes.Equal(receive, []byte{5, 0}) {
		return fail(fmt.Errorf("unexpected SOCKS handshake"))
	}
	req := []byte{5, command, 0, 1, 127, 0, 0, 1, 0, 0}
	if command == 3 {
		copy(req[4:8], []byte{0, 0, 0, 0})
	}
	binary.BigEndian.PutUint16(req[8:], uint16(port))
	if _, e = c.Write(req); e != nil {
		return fail(e)
	}
	header := make([]byte, 4)
	if _, e = io.ReadFull(c, header); e != nil {
		return fail(e)
	}
	if header[0] != 5 || header[1] != 0 {
		return fail(fmt.Errorf("SOCKS request rejected: %v", header))
	}
	var ip net.IP
	switch header[3] {
	case 1:
		ip = make(net.IP, 4)
	case 4:
		ip = make(net.IP, 16)
	default:
		return fail(fmt.Errorf("unsupported SOCKS relay address type"))
	}
	if _, e = io.ReadFull(c, ip); e != nil {
		return fail(e)
	}
	p := make([]byte, 2)
	if _, e = io.ReadFull(c, p); e != nil {
		return fail(e)
	}
	return c, &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(p))}, nil
}
