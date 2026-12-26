package app

import (
	"context"
	"crypto/tls"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

// ProbeCensor reuses the native public-IP DNS pinning and bounded dialer.
// Only the configured own domain may be probed; no arbitrary user URL,
// proxy, application request, credential or insecure TLS handshake.
func (p NativeNetworkProber) ProbeCensor(ctx context.Context, t workers.CensorTarget) (workers.CensorReceipt, error) {
	started := time.Now()
	r := workers.CensorReceipt{Verdict: "timeout"}
	if !p.AllowExternalProbe || p.OwnDomain == "" || !strings.EqualFold(t.Host, p.OwnDomain) || t.Port < 1 || t.Port > 65535 || (t.SNI != "" && !strings.EqualFold(t.SNI, t.Host)) {
		return r, errors.New("censor target unavailable or unapproved")
	}
	// The normal external tunnel check refuses the panel's own domain. This
	// dedicated path authorizes exactly that domain and still rejects private IPs.
	p.OwnDomain = ""
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ips, e := p.publicIPs(ctx, t.Host)
	if e != nil {
		return r, errors.New("censor DNS unconfirmed")
	}
	c, e := p.dialPinned(ctx, ips, strconv.Itoa(t.Port))
	if e != nil {
		r.Elapsed = time.Since(started)
		return r, nil
	}
	defer c.Close()
	if t.SNI != "" {
		tc := tls.Client(c, &tls.Config{ServerName: t.SNI, RootCAs: p.RootCAs, MinVersion: tls.VersionTLS12})
		if e = tc.HandshakeContext(ctx); e != nil {
			r.Elapsed = time.Since(started)
			return r, nil
		}
		if len(tc.ConnectionState().VerifiedChains) == 0 {
			return r, errors.New("TLS identity unconfirmed")
		}
	}
	r.Verdict = "ok"
	r.Elapsed = time.Since(started)
	return r, nil
}

var _ workers.CensorProbe = NativeNetworkProber{}

// The qualified provider wraps native probes; preserve its permit check at the
// dedicated own-domain probe boundary rather than bypassing via Native.
func (p qualifiedNetworkProbe) ProbeCensor(ctx context.Context, t workers.CensorTarget) (workers.CensorReceipt, error) {
	if e := runtimeAuthorityAvailable(p.Permit); e != nil {
		return workers.CensorReceipt{}, e
	}
	return p.Native.ProbeCensor(ctx, t)
}

var _ workers.CensorProbe = qualifiedNetworkProbe{}
