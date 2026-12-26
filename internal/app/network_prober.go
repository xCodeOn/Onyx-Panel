package app

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const warpRegistrationURL = "https://api.cloudflareclient.com/v0a2158/reg"
const networkIPProbeURL = "https://api.ipify.org"
const networkPingURL = "https://www.gstatic.com/generate_204"
const networkSpeedURL = "https://speed.cloudflare.com/__down?bytes=15000000"

// NetworkTunnelRequest contains a strictly pinned, private probe-only Xray
// outbound and a fixed upstream measurement URL. No user-supplied URL is
// fetched through the probe process. The adapter must not directly fall back.
type NetworkTunnelRequest struct {
	Kind     string
	Outbound store.Document
	URL      string
	MaxBytes int64
}
type NetworkTunnelReceipt struct {
	Status   int
	Bytes    int64
	Duration time.Duration
	Body     []byte
}
type NetworkTunnelProbe interface {
	ProbeTunnel(context.Context, NetworkTunnelRequest) (NetworkTunnelReceipt, error)
}

type NativeNetworkProber struct {
	Resolver                                  nodes.Resolver
	DialContext                               func(context.Context, string, string) (net.Conn, error) // explicit fixture/transport seam
	HTTPTransport                             http.RoundTripper                                       // explicit fixture seam; nil uses pinned production transport
	RootCAs                                   *x509.CertPool                                          // defaults to system trust; injected test trust only
	Tunnel                                    NetworkTunnelProbe
	AllowWARPRegistration, AllowExternalProbe bool
	Now                                       func() time.Time
	OwnDomain                                 string
}

func (p NativeNetworkProber) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}
func (p NativeNetworkProber) publicIPs(ctx context.Context, host string) ([]net.IP, error) {
	if !networkPublicHost(host, p.OwnDomain) {
		return nil, errors.New("probe destination is not public")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !nodes.PublicIP(ip) {
			return nil, errors.New("probe address is not public")
		}
		return []net.IP{ip}, nil
	}
	ips, e := nodes.NewClient(nil, p.Resolver).ResolvePublic(ctx, host)
	if e != nil {
		return nil, errors.New("probe DNS was rejected")
	}
	// Avoid DNS-answer-order jitter: prefer IPv4, then sort canonical
	// addresses numerically. Re-resolve on every operation; no cache or
	// fallback to an unvalidated host.
	unique := map[netip.Addr]bool{}
	addrs := []netip.Addr{}
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return nil, errors.New("probe DNS was rejected")
		}
		addr = addr.Unmap()
		if !unique[addr] {
			unique[addr] = true
			addrs = append(addrs, addr)
		}
	}
	sort.Slice(addrs, func(i, j int) bool {
		if addrs[i].Is4() != addrs[j].Is4() {
			return addrs[i].Is4()
		}
		return addrs[i].Compare(addrs[j]) < 0
	})
	pinned := []net.IP{}
	for _, addr := range addrs {
		pinned = append(pinned, net.IP(addr.AsSlice()))
	}
	return pinned, nil
}
func (p NativeNetworkProber) dialPinned(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	dial := p.DialContext
	if dial == nil {
		d := net.Dialer{Timeout: 5 * time.Second}
		dial = d.DialContext
	}
	for _, ip := range ips {
		// Recheck supplied IPs even if the resolver seam is replaced.
		if !nodes.PublicIP(ip) {
			return nil, errors.New("probe address is not public")
		}
		c, e := dial(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if e == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.New("probe connection failed")
}
func (p NativeNetworkProber) ProbeNetwork(ctx context.Context, r NetworkProbe) (store.Document, error) {
	switch r.Kind {
	case "reality-mask":
		if !p.AllowExternalProbe {
			return nil, errors.New("external mask probe not configured")
		}
		return p.realityMask(ctx, r.Destination)
	case "warp-register":
		return p.registerWARP(ctx)
	case "warp-test", "reality-selftest", "cascade-ping", "cascade-speed":
		if !p.AllowExternalProbe || p.Tunnel == nil {
			return nil, errors.New("external tunnel probe not configured")
		}
		return p.tunnelProbe(ctx, r)
	default:
		return nil, errors.New("unknown network probe kind")
	}
}
func (p NativeNetworkProber) realityMask(ctx context.Context, dest string) (store.Document, error) {
	host, port, e := net.SplitHostPort(strings.TrimSpace(dest))
	n, pe := strconv.Atoi(port)
	if e != nil || pe != nil || n < 1 || n > 65535 {
		return nil, errors.New("invalid Reality mask destination")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, e := p.publicIPs(ctx, host)
	if e != nil {
		return nil, e
	}
	conn, e := p.dialPinned(ctx, ips, port)
	if e != nil {
		return nil, e
	}
	defer conn.Close()
	// TLS's allowed group list is restricted to X25519, so a successful
	// authenticated TLS1.3 handshake with h2 ALPN proves all three capabilities.
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: p.RootCAs, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}, NextProtos: []string{"h2"}})
	if e = tlsConn.HandshakeContext(ctx); e != nil {
		return nil, errors.New("Reality mask TLS verification failed")
	}
	state := tlsConn.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "h2" || len(state.VerifiedChains) == 0 {
		return nil, errors.New("Reality mask lacks verified TLS1.3 HTTP/2")
	}
	return store.Document{"ok": true, "checked_at": p.now().Unix(), "tls": "1.3", "alpn": "h2", "curve": "X25519"}, nil
}
func (p NativeNetworkProber) registerWARP(ctx context.Context) (store.Document, error) {
	if !p.AllowWARPRegistration {
		return nil, errors.New("WARP device registration not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// Baseline endpoint/registration wire format. No credentials are sent to any
	// other host, no redirects and no process-proxy environment.
	host := "api.cloudflareclient.com"
	ips, e := p.publicIPs(ctx, host)
	if e != nil {
		return nil, e
	}
	rawKey := make([]byte, 32)
	if _, e = rand.Read(rawKey); e != nil {
		return nil, e
	}
	rawKey[0] &= 248
	rawKey[31] &= 127
	rawKey[31] |= 64
	priv, e := ecdh.X25519().NewPrivateKey(rawKey)
	if e != nil {
		return nil, e
	}
	key := base64.StdEncoding.EncodeToString(priv.Bytes())
	public := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	serial := make([]byte, 16)
	if _, e = rand.Read(serial); e != nil {
		return nil, e
	}
	payload := store.Document{"key": public, "install_id": "", "fcm_token": "", "tos": p.now().UTC().Format("2006-01-02T15:04:05.000Z"), "model": "Linux", "locale": "en_US", "serial_number": strings.ToUpper(hex.EncodeToString(serial))}
	body, e := json.Marshal(payload)
	if e != nil {
		return nil, e
	}
	transport := p.HTTPTransport
	if transport == nil {
		tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: p.RootCAs}, TLSHandshakeTimeout: 8 * time.Second, MaxResponseHeaderBytes: 64 << 10, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			h, port, e := net.SplitHostPort(address)
			if e != nil || h != host || port != "443" {
				return nil, errors.New("registration destination rejected")
			}
			return p.dialPinned(ctx, ips, port)
		}}
		defer tr.CloseIdleConnections()
		transport = tr
	}
	req, e := http.NewRequestWithContext(ctx, "POST", warpRegistrationURL, strings.NewReader(string(body)))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	client := http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, e := client.Do(req)
	if e != nil {
		return nil, errors.New("WARP registration request failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("WARP registration rejected (HTTP %d)", response.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, 65537))
	if e != nil || len(b) > 65536 {
		return nil, errors.New("invalid WARP registration response")
	}
	var envelope store.Document
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	if e = dec.Decode(&envelope); e != nil {
		return nil, errors.New("invalid WARP registration response")
	}
	var extra any
	if e = dec.Decode(&extra); e != io.EOF {
		return nil, errors.New("invalid WARP registration response")
	}
	cfg := store.Object(envelope["config"])
	if cfg == nil {
		cfg = envelope
	}
	intf := store.Object(cfg["interface"])
	addresses := store.Object(intf["addresses"])
	address := strings.Split(optional(networkStr(addresses["v4"]), "172.16.0.2"), "/")[0]
	ip, e := netip.ParseAddr(address)
	if e != nil || !ip.Is4() {
		return nil, errors.New("invalid WARP interface address")
	}
	peers := store.Array(cfg["peers"])
	if len(peers) == 0 {
		return nil, errors.New("invalid WARP peer response")
	}
	peer := store.Object(peers[0])
	peerKey := optional(networkStr(peer["public_key"]), networkWarpPeer)
	if !warpKey(peerKey) {
		return nil, errors.New("invalid WARP peer key")
	}
	endpoints := store.Object(peer["endpoint"])
	endpoint := networkStr(endpoints["host"])
	if endpoint == "" {
		host := "engage.cloudflareclient.com"
		if v4 := networkStr(endpoints["v4"]); v4 != "" {
			if h, _, e := net.SplitHostPort(v4); e == nil {
				host = h
			}
		}
		port := int64(2408)
		if ports := store.Array(endpoints["ports"]); len(ports) > 0 {
			port = store.Integer(ports[0])
		}
		endpoint = net.JoinHostPort(host, strconv.FormatInt(port, 10))
	}
	h, port, e := net.SplitHostPort(endpoint)
	n, pe := strconv.Atoi(port)
	if e != nil || pe != nil || n < 1 || n > 65535 {
		return nil, errors.New("invalid WARP peer endpoint")
	}
	if _, e = p.publicIPs(ctx, h); e != nil {
		return nil, errors.New("WARP peer endpoint DNS rejected")
	}
	clientID := networkStr(cfg["client_id"])
	if len(clientID) > 64 || !textWithin(clientID, 64) {
		return nil, errors.New("invalid WARP client id")
	}
	reserved := []int{}
	if clientID != "" {
		raw, e := base64.RawURLEncoding.DecodeString(strings.TrimRight(clientID, "="))
		if e != nil {
			raw, e = hex.DecodeString(clientID)
		}
		if e == nil {
			for i, v := range raw {
				if i == 3 {
					break
				}
				reserved = append(reserved, int(v))
			}
		}
	}
	state := store.Document{"private_key": key, "peer_public_key": peerKey, "address": ip.String(), "endpoint": endpoint, "reserved": reserved, "client_id": clientID, "registered_at": p.now().Unix(), "exit_ip": "", "checked_at": 0}
	return store.Document{"ok": true, "state": state}, nil
}
func (p NativeNetworkProber) tunnelProbe(ctx context.Context, r NetworkProbe) (store.Document, error) {
	var outbound store.Document
	var e error
	switch r.Kind {
	case "warp-test":
		outbound, e = p.warpProbeOutbound(ctx, r.Record)
	case "reality-selftest":
		outbound, e = probeRealityOutbound(r.Record, r.ClientSecret)
	case "cascade-ping", "cascade-speed":
		outbound, e = p.cascadeProbeOutbound(ctx, r.Record)
	}
	if e != nil {
		return nil, e
	}
	probe := NetworkTunnelRequest{Kind: r.Kind, Outbound: outbound, URL: networkIPProbeURL, MaxBytes: 256}
	if r.Kind == "cascade-ping" {
		probe.URL = networkPingURL
		probe.MaxBytes = 4096
	}
	if r.Kind == "cascade-speed" {
		probe.URL = networkSpeedURL
		probe.MaxBytes = 15_000_000
	}
	result, e := p.Tunnel.ProbeTunnel(ctx, probe)
	if e != nil {
		return nil, errors.New("tunnel probe failed")
	}
	if result.Status < 200 || result.Status >= 400 || result.Duration <= 0 {
		return nil, errors.New("invalid tunnel probe response")
	}
	res := store.Document{"ok": true, "checked_at": p.now().Unix(), "ms": result.Duration.Milliseconds()}
	if r.Kind == "cascade-speed" {
		if result.Status != 200 || result.Bytes != 15_000_000 {
			return nil, errors.New("incomplete tunnel speed sample")
		}
		seconds := result.Duration.Seconds()
		res["seconds"] = seconds
		res["mbps"] = float64(result.Bytes) * 8 / 1e6 / seconds
	} else if r.Kind == "warp-test" || r.Kind == "reality-selftest" {
		ip := net.ParseIP(strings.TrimSpace(string(result.Body)))
		if !nodes.PublicIP(ip) {
			return nil, errors.New("invalid tunnel exit IP")
		}
		res["exit_ip"] = ip.String()
	}
	return res, nil
}
func (p NativeNetworkProber) warpProbeOutbound(ctx context.Context, s store.Document) (store.Document, error) {
	private, peer := networkStr(s["private_key"]), optional(networkStr(s["peer_public_key"]), networkWarpPeer)
	if !warpKey(private) || !warpKey(peer) {
		return nil, errors.New("invalid WARP keys")
	}
	endpoint := optional(networkStr(s["endpoint"]), "engage.cloudflareclient.com:2408")
	host, port, e := net.SplitHostPort(endpoint)
	n, pe := strconv.Atoi(port)
	if e != nil || pe != nil || n < 1 || n > 65535 {
		return nil, errors.New("invalid WARP endpoint")
	}
	ips, e := p.publicIPs(ctx, host)
	if e != nil {
		return nil, e
	}
	address := optional(networkStr(s["address"]), "172.16.0.2")
	if ip, e := netip.ParseAddr(address); e != nil || !ip.Is4() {
		return nil, errors.New("invalid WARP address")
	}
	settings := store.Document{"secretKey": private, "address": []string{address}, "peers": []store.Document{{"publicKey": peer, "endpoint": net.JoinHostPort(ips[0].String(), port)}}, "mtu": 1280}
	reserved := []int{}
	switch v := s["reserved"].(type) {
	case []int:
		reserved = append(reserved, v...)
	case []any:
		for _, b := range v {
			n := store.Integer(b)
			if n < 0 || n > 255 {
				return nil, errors.New("invalid WARP reserved bytes")
			}
			reserved = append(reserved, int(n))
		}
	}
	if len(reserved) > 3 {
		return nil, errors.New("invalid WARP reserved bytes")
	}
	for _, b := range reserved {
		if b < 0 || b > 255 {
			return nil, errors.New("invalid WARP reserved byte")
		}
	}
	if len(reserved) > 0 {
		settings["reserved"] = reserved
	}
	return store.Document{"tag": "probe-egress", "protocol": "wireguard", "settings": settings}, nil
}
func probeRealityOutbound(s store.Document, secret string) (store.Document, error) {
	if !protocols.RealityEnabled(s) || !networkUUID.MatchString(secret) {
		return nil, errors.New("Reality selftest not configured")
	}
	d, e := protocols.RealityValidate(s)
	if e != nil {
		return nil, errors.New("Reality selftest state invalid")
	}
	names := stringList(d["server_names"])
	ids := stringList(d["short_ids"])
	if len(names) == 0 || len(ids) == 0 {
		return nil, errors.New("invalid Reality profile")
	}
	return store.Document{"tag": "probe-egress", "protocol": "vless", "settings": store.Document{"vnext": []store.Document{{"address": "127.0.0.1", "port": store.Integer(d["port"]), "users": []store.Document{{"id": secret, "encryption": "none", "flow": "xtls-rprx-vision", "level": 0}}}}}, "streamSettings": store.Document{"network": "tcp", "security": "reality", "realitySettings": store.Document{"serverName": names[0], "fingerprint": "chrome", "publicKey": d["public_key"], "shortId": ids[0], "spiderX": "/"}}}, nil
}

// cascadeProbeOutbound reconstructs only fields created by parseCascade.
// Arbitrary Xray config fragments (sockopt, dialerProxy, downloadSettings,
// external routing, etc.) are not accepted as probe input.
func (p NativeNetworkProber) cascadeProbeOutbound(ctx context.Context, r store.Document) (store.Document, error) {
	host := networkStr(r["address"])
	ips, e := p.publicIPs(ctx, host)
	if e != nil {
		return nil, e
	}
	port := store.Integer(r["port"])
	uuid := networkStr(r["uuid"])
	if port < 1 || port > 65535 || !networkUUID.MatchString(uuid) {
		return nil, errors.New("invalid cascade profile")
	}
	network, security, flow := networkStr(r["network"]), networkStr(r["security"]), networkStr(r["flow"])
	names := map[string]string{"tcp": "tcpSettings", "ws": "wsSettings", "httpupgrade": "httpupgradeSettings", "grpc": "grpcSettings", "xhttp": "xhttpSettings", "http": "httpSettings"}
	block, ok := names[network]
	if !ok || (security != "none" && security != "tls" && security != "reality") || (flow != "" && flow != "xtls-rprx-vision") || flow != "" && security == "none" {
		return nil, errors.New("unsupported cascade transport")
	}
	stream := store.Object(r["stream"])
	if stream == nil {
		stream = store.Document{}
	}
	out := store.Document{"network": network, "security": security}
	for k, v := range stream {
		d := store.Object(v)
		if d == nil {
			return nil, errors.New("invalid cascade stream settings")
		}
		valid := false
		if k == block {
			valid = validateCascadeTransport(network, d)
		}
		if k == "tlsSettings" && security == "tls" {
			valid = validateCascadeTLS(d)
		}
		if k == "realitySettings" && security == "reality" {
			valid = validateCascadeReality(d)
		}
		if !valid {
			return nil, errors.New("unsupported cascade stream setting")
		}
		out[k] = d
	}
	// Pin the network connection but preserve original hostname as TLS identity
	// when the share URL omitted an explicit SNI.
	if security == "tls" {
		tlsState := store.Object(out["tlsSettings"])
		copied := store.Document{}
		for k, v := range tlsState {
			copied[k] = v
		}
		tlsState = copied
		if networkStr(tlsState["serverName"]) == "" {
			tlsState["serverName"] = host
		}
		out["tlsSettings"] = tlsState
	} else if security == "reality" && out["realitySettings"] == nil {
		return nil, errors.New("missing cascade Reality settings")
	}
	u := store.Document{"id": uuid, "encryption": "none", "level": 0}
	if flow != "" {
		u["flow"] = flow
	}
	return store.Document{"tag": "probe-egress", "protocol": "vless", "settings": store.Document{"vnext": []store.Document{{"address": ips[0].String(), "port": port, "users": []store.Document{u}}}}, "streamSettings": out}, nil
}
func fieldsAllowed(d store.Document, keys ...string) bool {
	for k := range d {
		found := false
		for _, allow := range keys {
			if k == allow {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func safeStringFields(d store.Document, keys ...string) bool {
	for _, k := range keys {
		if v, ok := d[k]; ok {
			str, ok := v.(string)
			if !ok || !textWithin(str, 2048) {
				return false
			}
		}
	}
	return true
}
func safeStrings(v any) bool {
	switch a := v.(type) {
	case []string:
		for _, s := range a {
			if !textWithin(s, 2048) {
				return false
			}
		}
		return len(a) <= 64
	case []any:
		for _, s := range a {
			str, ok := s.(string)
			if !ok || !textWithin(str, 2048) {
				return false
			}
		}
		return len(a) <= 64
	default:
		return false
	}
}
func validateCascadeTransport(network string, d store.Document) bool {
	switch network {
	case "tcp":
		if !fieldsAllowed(d, "header") {
			return false
		}
		if v, ok := d["header"]; ok {
			h := store.Object(v)
			if h == nil || !fieldsAllowed(h, "type", "request") || networkStr(h["type"]) != "http" {
				return false
			}
			r := store.Object(h["request"])
			if r == nil || !fieldsAllowed(r, "path", "headers") {
				return false
			}
			if v, ok := r["path"]; ok && !safeStrings(v) {
				return false
			}
			if v, ok := r["headers"]; ok {
				headers := store.Object(v)
				if headers == nil || !fieldsAllowed(headers, "Host") || !safeStrings(headers["Host"]) {
					return false
				}
			}
		}
		return true
	case "ws":
		if !fieldsAllowed(d, "path", "headers", "maxEarlyData", "earlyDataHeaderName") || !safeStringFields(d, "path", "earlyDataHeaderName") {
			return false
		}
		if v, ok := d["headers"]; ok {
			h := store.Object(v)
			if h == nil || !fieldsAllowed(h, "Host") || !safeStringFields(h, "Host") {
				return false
			}
		}
		if v, ok := d["maxEarlyData"]; ok {
			n := store.Integer(v)
			if n < 0 || n > 1<<20 {
				return false
			}
		}
		return true
	case "httpupgrade":
		return fieldsAllowed(d, "path", "host") && safeStringFields(d, "path", "host")
	case "grpc":
		if !fieldsAllowed(d, "serviceName", "multiMode") || !safeStringFields(d, "serviceName") {
			return false
		}
		if v, ok := d["multiMode"]; ok {
			_, ok = v.(bool)
			return ok
		}
		return true
	case "xhttp":
		return fieldsAllowed(d, "path", "mode", "host") && safeStringFields(d, "path", "mode", "host")
	case "http":
		if !fieldsAllowed(d, "path", "host") || !safeStringFields(d, "path") {
			return false
		}
		if v, ok := d["host"]; ok {
			return safeStrings(v)
		}
		return true
	}
	return false
}
func validateCascadeTLS(d store.Document) bool {
	if !fieldsAllowed(d, "serverName", "fingerprint", "alpn", "allowInsecure") || !safeStringFields(d, "serverName", "fingerprint") {
		return false
	}
	if v, ok := d["allowInsecure"]; ok {
		b, ok := v.(bool)
		if !ok || b {
			return false
		}
	} // never certify an unverified TLS peer
	if v, ok := d["alpn"]; ok && !safeStrings(v) {
		return false
	}
	return true
}
func validateCascadeReality(d store.Document) bool {
	return fieldsAllowed(d, "serverName", "publicKey", "shortId", "fingerprint", "spiderX") && safeStringFields(d, "serverName", "publicKey", "shortId", "fingerprint", "spiderX") && networkStr(d["publicKey"]) != "" && networkStr(d["serverName"]) != ""
}

// NetworkRuntimePinner creates an independently copied daemon-rendering
// snapshot. Stored domain/endpoint fields remain unchanged for the UI and
// future revalidation. Inject only a trusted runtime pinner in deployment.
type NetworkRuntimePinner interface {
	PinNetworkRuntime(context.Context, NetworkState) (NetworkState, error)
}

func warpPolicyPresent(s store.Document) bool {
	v, ok := s["private_key"]
	if !ok || v == nil {
		return false
	}
	if value, isString := v.(string); isString {
		return value != ""
	}
	return true // malformed keys require validation, never silently ignored
}
func cascadePolicyEnabled(r store.Document) (bool, error) {
	enabled, ok := r["enabled"]
	if !ok || enabled == nil {
		return false, nil
	}
	b, ok := enabled.(bool)
	if !ok {
		return false, errors.New("invalid cascade enabled state")
	}
	return b, nil
}
func networkRuntimePinRequired(s NetworkState) bool {
	if warpPolicyPresent(s.Warp) {
		return true
	}
	for _, r := range s.Cascades {
		enabled, e := cascadePolicyEnabled(r)
		if e != nil || enabled {
			return true
		}
	}
	return false
}

// validatePinnedNetworkRuntime rejects malformed or nonnumeric daemon
// destinations even if an injected trusted pinner implementation is faulty.
func validatePinnedNetworkRuntime(s NetworkState) error {
	if warpPolicyPresent(s.Warp) {
		if !configuredWarp(s.Warp) {
			return errors.New("invalid pinned WARP keys")
		}
		host, port, e := net.SplitHostPort(networkStr(s.Warp["endpoint"]))
		n, pe := strconv.Atoi(port)
		if e != nil || pe != nil || n < 1 || n > 65535 || !nodes.PublicIP(net.ParseIP(host)) {
			return errors.New("WARP runtime destination not pinned public")
		}
	}
	for _, r := range s.Cascades {
		enabled, e := cascadePolicyEnabled(r)
		if e != nil {
			return e
		}
		if enabled && !nodes.PublicIP(net.ParseIP(networkStr(r["address"]))) {
			return errors.New("cascade runtime destination not pinned public")
		}
	}
	return nil
}

// PinNetworkRuntime uses the same public resolver/address policy as tunnel
// probes. Calling it immediately before render ensures daemon configs never
// resolve the user-selected upstream host independently after preflight.
func PinNetworkRuntime(ctx context.Context, s NetworkState, resolver nodes.Resolver, ownDomain string) (NetworkState, error) {
	return (NativeNetworkProber{Resolver: resolver, OwnDomain: ownDomain}).PinNetworkRuntime(ctx, s)
}
func (p NativeNetworkProber) PinNetworkRuntime(ctx context.Context, input NetworkState) (NetworkState, error) {
	s, e := cloneNetwork(input)
	if e != nil {
		return NetworkState{}, e
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if warpPolicyPresent(s.Warp) {
		o, e := p.warpProbeOutbound(ctx, s.Warp)
		if e != nil {
			return NetworkState{}, e
		}
		settings := store.Object(o["settings"])
		peers, ok := settings["peers"].([]store.Document)
		if !ok || len(peers) != 1 {
			return NetworkState{}, errors.New("invalid pinned WARP peer")
		}
		s.Warp["endpoint"] = peers[0]["endpoint"]
	}
	for _, r := range s.Cascades {
		enabled, e := cascadePolicyEnabled(r)
		if e != nil {
			return NetworkState{}, e
		}
		if !enabled {
			continue
		}

		o, e := p.cascadeProbeOutbound(ctx, r)
		if e != nil {
			return NetworkState{}, e
		}
		settings := store.Object(o["settings"])
		servers, ok := settings["vnext"].([]store.Document)
		if !ok || len(servers) != 1 {
			return NetworkState{}, errors.New("invalid pinned cascade peer")
		}
		r["address"] = servers[0]["address"]
		stream := store.Object(o["streamSettings"])
		copy := store.Document{}
		for k, v := range stream {
			if k != "network" && k != "security" {
				copy[k] = v
			}
		}
		r["stream"] = copy
	}
	if e = validatePinnedNetworkRuntime(s); e != nil {
		return NetworkState{}, e
	}
	return s, nil
}
