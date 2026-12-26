package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

type ComponentDrainProbe struct {
	Root, Domain, Prefix, Version, BinarySHA256 string
	Permit                                      *migrate.RuntimePermit
	Transport                                   http.RoundTripper // private fixture injection only
}

func (p ComponentDrainProbe) Verify(ctx context.Context, id string) error {
	if e := controllerRoot(p.Root, p.Permit); e != nil {
		return e
	}
	if !updateHex(id, 16) || !updateHex(p.BinarySHA256, 32) || p.Version == "" || !panelPathPattern.MatchString(p.Prefix) || !healDomain.MatchString(p.Domain) {
		return errors.New("invalid drain probe identity")
	}
	tr := p.Transport
	if p.Root == "/" && tr != nil {
		return errors.New("production drain transport must be fixed loopback")
	}
	if tr == nil {
		if p.Root != "/" {
			return errors.New("fixture drain transport required")
		}
		tr = &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "tcp", "127.0.0.1:8090")
		}}
	}
	client := http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	for {
		req, e := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:8090"+p.Prefix+"/__drain-health", nil)
		if e != nil {
			return e
		}
		req.Host = p.Domain
		req.Header.Set("Cache-Control", "no-cache")
		res, e := client.Do(req)
		if e == nil {
			b, re := io.ReadAll(io.LimitReader(res.Body, 65))
			res.Body.Close()
			if re == nil && res.StatusCode == 200 && string(b) == "OK" && res.Header.Get("X-Onyx-Maintenance-ID") == id && res.Header.Get("X-Onyx-Version") == p.Version && strings.EqualFold(res.Header.Get("X-Onyx-Binary-SHA256"), p.BinarySHA256) {
				return nil
			}
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.New("panel maintenance drain not confirmed")
		case <-timer.C:
		}
	}
}
