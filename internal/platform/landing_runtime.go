package platform

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

var landingAssetName = regexp.MustCompile(`^panel-site(?:-[a-f0-9]{12})?\.(?:css|js)$`)

// LandingLoopbackVerifier verifies the actual Caddy public route over TLS,
// pinned to localhost and configured domain, never redirecting or using a
// proxy. The static relay reads published files; no service restart needed
// unless independent validation proves a different deployment behavior.
type LandingLoopbackVerifier struct {
	Domain string
	Permit *migrate.RuntimePermit
}

func (p LandingLoopbackVerifier) get(ctx context.Context, path string) (http.Header, string, error) {
	if _, ok := p.Permit.ReceiptIdentity(); !ok {
		return nil, "", errors.New("landing runtime qualification unavailable")
	}
	if p.Domain == "" || len(p.Domain) > 253 || strings.ContainsAny(p.Domain, "/\\:@?#\r\n\x00") || net.ParseIP(p.Domain) != nil {
		return nil, "", errors.New("invalid landing domain")
	}
	if path != "/" && !landingAssetName.MatchString(strings.TrimPrefix(path, "/")) {
		return nil, "", errors.New("invalid landing asset path")
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: p.Domain, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		if addr != p.Domain+":443" {
			return nil, errors.New("unapproved destination")
		}
		return d.DialContext(ctx, "tcp", "127.0.0.1:443")
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, "GET", "https://"+p.Domain+path, nil)
	if e != nil {
		return nil, "", e
	}
	res, e := client.Do(req)
	if e != nil {
		return nil, "", errors.New("landing HTTPS unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, "", errors.New("landing not available")
	}
	body, e := io.ReadAll(io.LimitReader(res.Body, 4<<20+1))
	if e != nil || len(body) > 4<<20 {
		return nil, "", errors.New("landing response invalid")
	}
	return res.Header, string(body), nil
}
func (p LandingLoopbackVerifier) VerifyPublicHeaders(ctx context.Context) (http.Header, error) {
	h, _, e := p.get(ctx, "/")
	return h, e
}
func (p LandingLoopbackVerifier) Activate(ctx context.Context, publication landing.Publication) error {
	if !publication.Exists {
		return errors.New("public landing rollback requires an existing verified page")
	}
	h, b, e := p.get(ctx, "/")
	if e != nil || h.Get("Content-Security-Policy") != landing.PublicCSP || b != publication.HTML {
		return errors.New("published landing HTML or CSP not verified")
	}
	for _, a := range []struct{ name, body string }{{publication.CSSName, publication.CSS}, {publication.JSName, publication.JS}} {
		if a.name == "" {
			continue
		}
		_, actual, e := p.get(ctx, "/"+a.name)
		if e != nil || actual != a.body {
			return errors.New("published landing asset not verified")
		}
	}
	return nil
}
