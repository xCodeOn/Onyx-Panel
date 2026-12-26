package platform

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
)

const checkIPURL = "https://api.ipify.org"
const checkSpeedURL = "https://speed.cloudflare.com/__down?bytes=25000000"
const checkSpeedBytes int64 = 25000000

func checkDialAddress(address string) (string, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil || port != "443" || (host != "api.ipify.org" && host != "speed.cloudflare.com") {
		return "", errors.New("probe endpoint not permitted")
	}
	return host, nil
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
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

// socksAuthConnect performs authenticated SOCKS5h: DNS for the fixed probe
// host is resolved by the proxy, not locally. No CONNECT to arbitrary hosts.
func socksAuthConnect(conn net.Conn, host, user, password string) error {
	if _, e := checkDialAddress(net.JoinHostPort(host, "443")); e != nil {
		return e
	}
	if len(user) == 0 || len(user) > 255 || len(password) == 0 || len(password) > 255 {
		return errors.New("invalid temporary SOCKS credential")
	}
	if e := writeAll(conn, []byte{5, 1, 2}); e != nil {
		return e
	}
	var answer [2]byte
	if _, e := io.ReadFull(conn, answer[:]); e != nil || answer != [2]byte{5, 2} {
		return errors.New("SOCKS authentication required")
	}
	auth := append([]byte{1, byte(len(user))}, []byte(user)...)
	auth = append(auth, byte(len(password)))
	auth = append(auth, []byte(password)...)
	if e := writeAll(conn, auth); e != nil {
		return e
	}
	if _, e := io.ReadFull(conn, answer[:]); e != nil || answer != [2]byte{1, 0} {
		return errors.New("SOCKS authentication rejected")
	}
	target := append([]byte{5, 1, 0, 3, byte(len(host))}, []byte(host)...)
	target = append(target, 1, 187)
	if e := writeAll(conn, target); e != nil {
		return e
	}
	var header [4]byte
	if _, e := io.ReadFull(conn, header[:]); e != nil || header[0] != 5 || header[1] != 0 || header[2] != 0 {
		return errors.New("SOCKS connection failed")
	}
	n := 0
	switch header[3] {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		var size [1]byte
		if _, e := io.ReadFull(conn, size[:]); e != nil {
			return e
		}
		n = int(size[0])
	default:
		return errors.New("invalid SOCKS response")
	}
	var discard [257]byte
	_, e := io.ReadFull(conn, discard[:n+2])
	return e
}
func probeTransport(process VLESSCheckProcess, port int, user, password string) *http.Transport {
	return &http.Transport{
		Proxy: nil, DisableCompression: true, DisableKeepAlives: true, ForceAttemptHTTP2: true,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, e := checkDialAddress(address)
			if e != nil {
				return nil, e
			}
			// Confirm current listener still belongs to this process immediately before
			// every dial, not only once during startup.
			readyCtx, cancel := context.WithTimeout(ctx, time.Second)
			e = process.Ready(readyCtx, port)
			cancel()
			if e != nil {
				return nil, e
			}
			conn, e := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if e != nil {
				return nil, e
			}
			deadline := time.Now().Add(8 * time.Second)
			if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
				deadline = d
			}
			_ = conn.SetDeadline(deadline)
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			e = socksAuthConnect(conn, host, user, password)
			stop()
			if e != nil || ctx.Err() != nil {
				conn.Close()
				if e != nil {
					return nil, e
				}
				return nil, ctx.Err()
			}
			if e = conn.SetDeadline(time.Time{}); e != nil {
				conn.Close()
				return nil, e
			}
			return conn, nil
		},
	}
}
func checkHTTP(ctx context.Context, client *http.Client, endpoint string, limit int64) (int64, []byte, error) {
	if endpoint != checkIPURL && endpoint != checkSpeedURL {
		return 0, nil, errors.New("probe endpoint not permitted")
	}
	req, e := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if e != nil {
		return 0, nil, e
	}
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", "Onyx-Panel-VLESS-Check/1")
	req.Header.Set("Accept-Encoding", "identity")
	response, e := client.Do(req)
	if e != nil {
		return 0, nil, e
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > limit || response.Header.Get("Content-Encoding") != "" && response.Header.Get("Content-Encoding") != "identity" {
		return 0, nil, errors.New("probe response rejected")
	}
	if endpoint == checkIPURL {
		body, e := io.ReadAll(io.LimitReader(response.Body, limit+1))
		if e != nil || int64(len(body)) > limit {
			return 0, nil, errors.New("invalid IP probe response")
		}
		return int64(len(body)), body, nil
	}
	n, e := io.Copy(io.Discard, io.LimitReader(response.Body, limit+1))
	if e != nil || n != limit {
		return 0, nil, errors.New("invalid speed probe response")
	}
	return n, nil, nil
}
func probeThroughSOCKS(parent context.Context, process VLESSCheckProcess, port int, user, password string) (VLESSCheckResult, error) {
	transport := probeTransport(process, port, user, password)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ipCtx, cancelIP := context.WithTimeout(parent, 15*time.Second)
	start := time.Now()
	_, body, e := checkHTTP(ipCtx, client, checkIPURL, 128)
	delay := time.Since(start).Milliseconds()
	cancelIP()
	if e != nil {
		return VLESSCheckResult{}, errors.New("Выход через профиль не отвечает.")
	}
	ip := strings.TrimSpace(string(body))
	if !nodes.PublicIP(net.ParseIP(ip)) {
		return VLESSCheckResult{}, errors.New("Некорректный адрес выхода профиля.")
	}
	// Legacy success means connectivity confirmed by ipify. A failed secondary
	// speed download leaves speed=0 (unavailable), never an invented throughput.
	speedCtx, cancelSpeed := context.WithTimeout(parent, 25*time.Second)
	start = time.Now()
	n, _, e := checkHTTP(speedCtx, client, checkSpeedURL, checkSpeedBytes)
	elapsed := time.Since(start)
	cancelSpeed()
	speed := int64(0)
	if e == nil && n > 0 && elapsed > 0 {
		speed = int64(float64(n) / elapsed.Seconds())
	}
	if parent.Err() != nil {
		return VLESSCheckResult{}, fmt.Errorf("probe canceled: %w", parent.Err())
	}
	return VLESSCheckResult{IP: ip, Delay: delay, Speed: speed}, nil
}
