package app

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// NativeXrayTunnel is an opt-in runtime adapter for real probe requests.
// Its executable and expected SHA256 are installation-controlled, never
// received from an HTTP form. This adapter does not start system services or
// alter production config. Each probe owns a temporary, authenticated,
// loopback-only process and has no direct fallback outbound.
type NativeXrayTunnel struct {
	Binary, SHA256, TempRoot string
	Resolver                 nodes.Resolver
	Permit                   *migrate.RuntimePermit
	XrayDigest               func() (string, error)
}

func validateProbeRequest(r NetworkTunnelRequest) error {
	switch r.Kind {
	case "warp-test", "reality-selftest":
		if r.URL != networkIPProbeURL || r.MaxBytes != 256 {
			return errors.New("invalid probe endpoint")
		}
	case "cascade-ping":
		if r.URL != networkPingURL || r.MaxBytes != 4096 {
			return errors.New("invalid probe endpoint")
		}
	case "cascade-speed":
		if r.URL != networkSpeedURL || r.MaxBytes != 15_000_000 {
			return errors.New("invalid probe endpoint")
		}
	default:
		return errors.New("unknown probe kind")
	}
	d := r.Outbound
	if networkStr(d["tag"]) != "probe-egress" || !fieldsAllowed(d, "tag", "protocol", "settings", "streamSettings") {
		return errors.New("invalid probe outbound")
	}
	settings := store.Object(d["settings"])
	if settings == nil {
		return errors.New("invalid probe settings")
	}
	if networkStr(d["protocol"]) == "wireguard" {
		if r.Kind != "warp-test" || !fieldsAllowed(settings, "secretKey", "address", "peers", "mtu", "reserved") {
			return errors.New("invalid WARP probe")
		}
		b, _ := json.Marshal(settings["peers"])
		var peers []store.Document
		if json.Unmarshal(b, &peers) != nil || len(peers) != 1 || !fieldsAllowed(peers[0], "publicKey", "endpoint") {
			return errors.New("invalid WARP probe peer")
		}
		host, port, e := net.SplitHostPort(networkStr(peers[0]["endpoint"]))
		if e != nil || port == "" || !nodes.PublicIP(net.ParseIP(host)) {
			return errors.New("WARP probe peer not pinned public")
		}
		return nil
	}
	if networkStr(d["protocol"]) != "vless" || !fieldsAllowed(settings, "vnext") {
		return errors.New("invalid VLESS probe")
	}
	b, _ := json.Marshal(settings["vnext"])
	var vnext []store.Document
	if json.Unmarshal(b, &vnext) != nil || len(vnext) != 1 || !fieldsAllowed(vnext[0], "address", "port", "users") {
		return errors.New("invalid VLESS probe server")
	}
	host := networkStr(vnext[0]["address"])
	port := store.Integer(vnext[0]["port"])
	if port < 1 || port > 65535 {
		return errors.New("invalid VLESS probe port")
	}
	if r.Kind == "reality-selftest" {
		if host != "127.0.0.1" {
			return errors.New("invalid Reality selftest destination")
		}
	} else if !nodes.PublicIP(net.ParseIP(host)) {
		return errors.New("cascade probe is not pinned public")
	}
	stream := store.Object(d["streamSettings"])
	network, security := networkStr(stream["network"]), networkStr(stream["security"])
	names := map[string]string{"tcp": "tcpSettings", "ws": "wsSettings", "httpupgrade": "httpupgradeSettings", "grpc": "grpcSettings", "xhttp": "xhttpSettings", "http": "httpSettings"}
	block, ok := names[network]
	if !ok || (security != "none" && security != "tls" && security != "reality") {
		return errors.New("invalid probe stream")
	}
	for k, v := range stream {
		if k == "network" || k == "security" {
			continue
		}
		x := store.Object(v)
		valid := false
		if k == block {
			valid = validateCascadeTransport(network, x)
		}
		if k == "tlsSettings" && security == "tls" {
			valid = validateCascadeTLS(x)
		}
		if k == "realitySettings" && security == "reality" {
			valid = validateCascadeReality(x)
		}
		if !valid {
			return errors.New("unsafe probe stream setting")
		}
	}
	return nil
}
func (t NativeXrayTunnel) ProbeTunnel(ctx context.Context, r NetworkTunnelRequest) (NetworkTunnelReceipt, error) {
	if e := runtimeAuthorityAvailable(t.Permit); e != nil {
		return NetworkTunnelReceipt{}, e
	}
	if e := validateProbeRequest(r); e != nil {
		return NetworkTunnelReceipt{}, e
	}
	if t.Binary != platform.Xray {
		return NetworkTunnelReceipt{}, errors.New("unexpected Xray probe executable")
	}
	if e := trustedProbeDir(t.TempRoot); e != nil {
		return NetworkTunnelReceipt{}, e
	}
	digest := t.SHA256
	if t.XrayDigest != nil {
		var e error
		digest, e = t.XrayDigest()
		if e != nil {
			return NetworkTunnelReceipt{}, errors.New("qualified Xray digest refresh unavailable")
		}
	}
	binary, e := openQualifiedCore(t.Binary, digest, 128<<20)
	if e != nil {
		return NetworkTunnelReceipt{}, e
	}
	defer binary.Close()

	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	dir, e := os.MkdirTemp(t.TempRoot, "onyx-probe-")
	if e != nil {
		return NetworkTunnelReceipt{}, errors.New("temporary probe directory unavailable")
	}
	defer os.RemoveAll(dir)
	holder, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return NetworkTunnelReceipt{}, errors.New("local probe port unavailable")
	}
	port := holder.Addr().(*net.TCPAddr).Port
	// A random RFC1929 username/password protects the local temporary listener
	// from unrelated local clients. On shutdown there is no persisted account.
	credential := make([]byte, 32)
	if _, e = rand.Read(credential); e != nil {
		holder.Close()
		return NetworkTunnelReceipt{}, e
	}
	username, password := hex.EncodeToString(credential[:16]), hex.EncodeToString(credential[16:])
	cfg := store.Document{"log": store.Document{"loglevel": "none"}, "inbounds": []store.Document{{"tag": "probe", "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": store.Document{"auth": "password", "accounts": []store.Document{{"user": username, "pass": password}}, "udp": false}}}, "outbounds": []store.Document{r.Outbound}, "routing": store.Document{"rules": []store.Document{{"type": "field", "inboundTag": []string{"probe"}, "outboundTag": "probe-egress"}}}}
	b, e := json.Marshal(cfg)
	if e != nil {
		holder.Close()
		return NetworkTunnelReceipt{}, e
	}
	config := filepath.Join(dir, "probe.json")
	if e = os.WriteFile(config, b, 0600); e != nil {
		holder.Close()
		return NetworkTunnelReceipt{}, e
	}
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "XRAY_LOCATION_ASSET=" + filepath.Dir(t.Binary)}
	checkCtx, checkCancel := context.WithTimeout(ctx, 8*time.Second)
	check := exec.CommandContext(checkCtx, "/proc/self/fd/3", "run", "-test", "-c", config)
	check.Args[0] = t.Binary
	check.ExtraFiles = []*os.File{binary}
	check.Dir = dir
	check.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	check.WaitDelay = 2 * time.Second
	check.Env = env
	check.Stdout = io.Discard
	check.Stderr = io.Discard
	e = check.Run()
	checkCancel()
	holder.Close()
	if e != nil {
		return NetworkTunnelReceipt{}, errors.New("probe configuration rejected")
	}
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "run", "-c", config)
	cmd.Args[0] = t.Binary
	cmd.ExtraFiles = []*os.File{binary}
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = env
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if e = cmd.Start(); e != nil {
		return NetworkTunnelReceipt{}, errors.New("probe process unavailable")
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
	}()
	socksAddr := fmt.Sprintf("127.0.0.1:%d", port)
	// Confirm authenticated SOCKS handshake; a mere TCP accept isn't proof.
	ready := false
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return NetworkTunnelReceipt{}, errors.New("probe process stopped")
		default:
		}
		if !probeOwnsPort(cmd.Process.Pid, port) {
			select {
			case <-ctx.Done():
				return NetworkTunnelReceipt{}, ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		c, e := net.DialTimeout("tcp4", socksAddr, 200*time.Millisecond)
		if e == nil {
			c.SetDeadline(time.Now().Add(time.Second))
			e = socksAuthenticate(c, username, password)
			c.Close()
			if e == nil {
				ready = true
				break
			}
		}
		select {
		case <-ctx.Done():
			return NetworkTunnelReceipt{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !ready {
		return NetworkTunnelReceipt{}, errors.New("authenticated probe listener unavailable")
	}
	// Fixed target, strict public DNS validation, pinned IP passed through the
	// SOCKS handshake (no proxy-side hostname resolution or redirect to LAN).
	req, e := http.NewRequestWithContext(ctx, "GET", r.URL, nil)
	if e != nil {
		return NetworkTunnelReceipt{}, e
	}
	host := req.URL.Hostname()
	ips, e := nodes.NewClient(nil, t.Resolver).ResolvePublic(ctx, host)
	if e != nil {
		return NetworkTunnelReceipt{}, errors.New("probe target DNS rejected")
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 8 * time.Second, MaxResponseHeaderBytes: 64 << 10, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		h, p, e := net.SplitHostPort(address)
		if e != nil || h != host || p != "443" {
			return nil, errors.New("probe target changed")
		}
		for _, ip := range ips {
			if !nodes.PublicIP(ip) {
				return nil, errors.New("probe DNS target rejected")
			}
			conn, e := socksConnect(ctx, socksAddr, username, password, ip, 443)
			if e == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, errors.New("probe tunnel connection failed")
	}}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 30 * time.Second}
	began := time.Now()
	res, e := client.Do(req)
	if e != nil {
		return NetworkTunnelReceipt{}, errors.New("tunnel HTTPS probe failed")
	}
	defer res.Body.Close()
	receipt := NetworkTunnelReceipt{Status: res.StatusCode}
	if r.Kind == "cascade-speed" {
		receipt.Bytes, e = io.Copy(io.Discard, io.LimitReader(res.Body, r.MaxBytes+1))
	} else {
		receipt.Body, e = io.ReadAll(io.LimitReader(res.Body, r.MaxBytes+1))
		receipt.Bytes = int64(len(receipt.Body))
	}
	receipt.Duration = time.Since(began)
	if e != nil || receipt.Bytes > r.MaxBytes {
		return NetworkTunnelReceipt{}, errors.New("invalid probe response size")
	}
	select {
	case <-done:
		return NetworkTunnelReceipt{}, errors.New("probe process stopped")
	default:
	}
	return receipt, nil
}
func writeAll(c net.Conn, b []byte) error {
	for len(b) > 0 {
		n, e := c.Write(b)
		if e != nil {
			return e
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func socksAuthenticate(c net.Conn, user, pass string) error {
	if len(user) == 0 || len(user) > 255 || len(pass) == 0 || len(pass) > 255 {
		return errors.New("invalid probe authentication")
	}
	if e := writeAll(c, []byte{5, 1, 2}); e != nil {
		return e
	}
	reply := make([]byte, 2)
	if _, e := io.ReadFull(c, reply); e != nil {
		return e
	}
	if reply[0] != 5 || reply[1] != 2 {
		return errors.New("probe requires authenticated SOCKS")
	}
	msg := append([]byte{1, byte(len(user))}, []byte(user)...)
	msg = append(msg, byte(len(pass)))
	msg = append(msg, []byte(pass)...)
	if e := writeAll(c, msg); e != nil {
		return e
	}
	if _, e := io.ReadFull(c, reply); e != nil {
		return e
	}
	if reply[0] != 1 || reply[1] != 0 {
		return errors.New("probe authentication rejected")
	}
	return nil
}
func socksConnect(ctx context.Context, address, user, pass string, ip net.IP, port int) (net.Conn, error) {
	if !nodes.PublicIP(ip) || port != 443 {
		return nil, errors.New("unsafe probe SOCKS destination")
	}
	dial := net.Dialer{Timeout: 4 * time.Second}
	c, e := dial.DialContext(ctx, "tcp4", address)
	if e != nil {
		return nil, e
	}
	fail := func(e error) (net.Conn, error) { c.Close(); return nil, e }
	c.SetDeadline(time.Now().Add(6 * time.Second))
	if e = socksAuthenticate(c, user, pass); e != nil {
		return fail(e)
	}
	req := []byte{5, 1, 0}
	if a := ip.To4(); a != nil {
		req = append(req, 1)
		req = append(req, a...)
	} else {
		req = append(req, 4)
		req = append(req, ip.To16()...)
	}
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, uint16(port))
	req = append(req, p...)
	if e = writeAll(c, req); e != nil {
		return fail(e)
	}
	header := make([]byte, 4)
	if _, e = io.ReadFull(c, header); e != nil {
		return fail(e)
	}
	if header[0] != 5 || header[1] != 0 {
		return fail(errors.New("SOCKS connection rejected"))
	}
	n := 0
	switch header[3] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		b := make([]byte, 1)
		if _, e = io.ReadFull(c, b); e != nil {
			return fail(e)
		}
		n = int(b[0])
	default:
		return fail(errors.New("invalid SOCKS response"))
	}
	reply := make([]byte, n+2)
	if _, e = io.ReadFull(c, reply); e != nil {
		return fail(e)
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// probeOwnsPort proves that the temporary child owns the listening socket,
// not an unrelated process that occupied the ephemeral port after release.
func probeOwnsPort(pid, port int) bool {
	if pid <= 0 || port < 1024 || port > 65535 {
		return false
	}
	f, e := os.Open(fmt.Sprintf("/proc/%d/net/tcp", pid))
	if e != nil {
		return false
	}
	raw, e := io.ReadAll(io.LimitReader(f, 16<<20))
	f.Close()
	if e != nil || len(raw) >= 16<<20 {
		return false
	}
	target := fmt.Sprintf("0100007F:%04X", port)
	sockets := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 9 && fields[1] == target && fields[3] == "0A" {
			sockets["socket:["+fields[9]+"]"] = true
		}
	}
	if len(sockets) == 0 {
		return false
	}
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, e := os.ReadDir(dir)
	if e != nil {
		return false
	}
	for _, entry := range entries {
		v, e := os.Readlink(filepath.Join(dir, entry.Name()))
		if e == nil && sockets[v] {
			return true
		}
	}
	return false
}
