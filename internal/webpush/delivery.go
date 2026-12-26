package webpush

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// NewHTTPClient is an optional real egress client. It refuses private,
// link-local and reserved addresses, resolves anew for each connection and
// pins the actual dial to that checked IP. No proxy and no redirects.
func NewHTTPClient(resolver Resolver) *http.Client {
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 16384, DisableCompression: true, DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(addr)
		if e != nil || port != "443" {
			return nil, errors.New("push destination rejected")
		}
		ips := []netip.Addr{}
		if ip, e := netip.ParseAddr(host); e == nil {
			ips = append(ips, ip)
		} else {
			ips, e = resolver.LookupNetIP(ctx, "ip", host)
			if e != nil {
				return nil, errors.New("push DNS failed")
			}
		}
		if len(ips) == 0 || len(ips) > 32 {
			return nil, errors.New("push DNS unavailable")
		}
		for _, ip := range ips {
			if !publicIP(ip) || ip.Zone() != "" {
				return nil, errors.New("push DNS returned non-public address")
			}
		}
		for _, ip := range ips {
			conn, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
			if e == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, errors.New("push connection failed")
	}}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type DeliveryResult struct{ Sent, Gone, Failed, Skipped int }

// Notify sends an empty VAPID ping via explicit client. Only 404/410 remove an
// endpoint. Transient errors retain the record. Never expose endpoint or JWT
// in logs or returned errors.
func (s *Store) Notify(ctx context.Context, client HTTPDoer) (DeliveryResult, error) {
	var result DeliveryResult
	if client == nil {
		return result, errors.New("push delivery unavailable")
	}
	subs, e := s.Subscriptions()
	if e != nil {
		return result, e
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	dead := map[string]Subscription{}
	for i, sub := range subs {
		if ctx.Err() != nil {
			result.Skipped = len(subs) - i
			break
		}
		rctx, stop := context.WithTimeout(ctx, 10*time.Second)
		r, e := s.PingRequest(rctx, sub)
		if e != nil {
			stop()
			result.Failed++
			continue
		}
		resp, e := client.Do(r)
		if e != nil || resp == nil {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			stop()
			result.Failed++
			continue
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		stop()
		switch resp.StatusCode {
		case 200, 201, 202:
			result.Sent++
		case 404, 410:
			result.Gone++
			dead[sub.Endpoint] = sub
		default:
			result.Failed++
		}
	}
	if len(dead) > 0 {
		e = s.lock(func() error {
			a, e := s.loadSubs()
			if e != nil {
				return e
			}
			out := make([]Subscription, 0, len(a))
			for _, sub := range a {
				if prev, ok := dead[sub.Endpoint]; !ok || prev != sub {
					out = append(out, sub)
				}
			}
			return store.AtomicJSON(s.path("push-subscriptions.json"), out)
		})
		if e != nil {
			return result, errors.New("push cleanup failed")
		}
	}
	return result, ctx.Err()
}
