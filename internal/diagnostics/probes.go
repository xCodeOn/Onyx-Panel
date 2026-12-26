package diagnostics

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var domainPattern = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
var pathPattern = regexp.MustCompile(`^(/[A-Za-z0-9_-]+)*$`)

// HTTPSProbe is for the installer-configured panel domain only, never
// request-provided arbitrary destinations. It sends no secrets, verifies TLS,
// follows no redirects and doesn't read more than 1024 response bytes.
type HTTPSProbe struct{ domain, path string }

func NewHTTPSProbe(domain, path string) (HTTPSProbe, error) {
	if len(domain) > 253 || !domainPattern.MatchString(domain) || len(path) > 256 || !pathPattern.MatchString(path) {
		return HTTPSProbe{}, errors.New("invalid panel domain or base path")
	}
	return HTTPSProbe{domain, path}, nil
}
func (h HTTPSProbe) Resolve(ctx context.Context) ([]netip.Addr, error) {
	if h.domain == "" {
		return nil, errors.New("not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", h.domain)
}
func (h HTTPSProbe) CertExpiry(ctx context.Context) (time.Time, error) {
	if h.domain == "" {
		return time.Time{}, errors.New("not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: &tls.Config{ServerName: h.domain, MinVersion: tls.VersionTLS12}}
	conn, e := d.DialContext(ctx, "tcp", net.JoinHostPort(h.domain, "443"))
	if e != nil {
		return time.Time{}, e
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return time.Time{}, errors.New("missing peer certificate")
	}
	return certs[0].NotAfter, nil
}
func (h HTTPSProbe) Health(ctx context.Context) (int, string, error) {
	if h.domain == "" {
		return 0, "", errors.New("not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, DisableCompression: true, MaxResponseHeaderBytes: 16384}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+h.domain+h.path+"/__health", nil)
	if e != nil {
		return 0, "", e
	}
	r.Header.Set("User-Agent", "OnyxPanel-Diag")
	resp, e := client.Do(r)
	if e != nil {
		return 0, "", e
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 1025))
	if e != nil {
		return 0, "", e
	}
	if len(b) > 1024 {
		return resp.StatusCode, "", errors.New("health response too large")
	}
	return resp.StatusCode, string(b), nil
}

// ProcListening parses /proc/net/tcp{,6} and udp{,6} fixture text, rejecting
// malformed rows rather than silently reporting data as present.
func ProcListening(text string, tcp bool) ([]int, error) {
	if len(text) > 8<<20 {
		return nil, errors.New("socket inventory too large")
	}
	lines := strings.Split(text, "\n")
	if len(lines) == 0 || !strings.Contains(lines[0], "local_address") {
		return nil, errors.New("invalid socket header")
	}
	ports := []int{}
	for _, line := range lines[1:] {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		if len(parts) < 4 {
			return nil, errors.New("malformed socket row")
		}
		_, p, ok := strings.Cut(parts[1], ":")
		if !ok {
			return nil, errors.New("invalid socket address")
		}
		v, e := strconv.ParseUint(p, 16, 16)
		if e != nil {
			return nil, fmt.Errorf("invalid port: %w", e)
		}
		if tcp && parts[3] != "0A" {
			continue
		}
		ports = append(ports, int(v))
	}
	return ports, nil
}
