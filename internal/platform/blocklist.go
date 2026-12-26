package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
)

const OISDHost = "small.oisd.nl"
const MinOISDBytes = 100000

// Keep the raw candidate within the existing journalled system-controller
// per-file cap, rather than consuming memory beyond the transaction budget.
const MaxOISDBytes = 16 << 20
const MinOISDRules = 1000

type BlocklistReceipt struct {
	Raw       []byte
	List      securitypolicy.BlockList
	SHA256    string
	FetchedAt time.Time
}
type BlocklistDNS func(context.Context, string) ([]net.IP, error)
type OISDBlocklistSource struct {
	// An injected RoundTripper is for trusted fixture or separately validated
	// transport. The default uses strict TLS and pins public DNS answers.
	Transport http.RoundTripper
	Resolve   BlocklistDNS
	Clock     func() time.Time
}

func (s OISDBlocklistSource) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}
func (s OISDBlocklistSource) transport() *http.Transport {
	resolve := s.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, h string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", h)
		}
	}
	dial := net.Dialer{Timeout: 20 * time.Second}
	return &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true, ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 20 * time.Second, ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			h, p, e := net.SplitHostPort(address)
			if e != nil || !strings.EqualFold(h, OISDHost) || p != "443" {
				return nil, errors.New("blocklist destination not allowed")
			}
			ips, e := resolve(ctx, OISDHost)
			if e != nil || len(ips) == 0 {
				return nil, errors.New("blocklist DNS unavailable")
			}
			for _, ip := range ips {
				if !nodes.PublicIP(ip) {
					return nil, errors.New("blocklist DNS points to non-public address")
				}
			}
			var last error
			for _, ip := range ips {
				conn, e := dial.DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
				if e == nil {
					return conn, nil
				}
				last = e
			}
			return nil, last
		},
	}
}
func validOISDRedirect(req *http.Request, via []*http.Request) error {
	// Never forward to an arbitrary host, path, port or query. 301 canonical
	// slash redirects on the single configured origin only are acceptable.
	u := req.URL
	if len(via) > 3 || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), OISDHost) || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") || (u.Path != "" && u.Path != "/") {
		return errors.New("unsafe blocklist redirect")
	}
	return nil
}

// Fetch returns only verified raw and parsed candidate data. The separate
// SystemController commits cache, zones and metadata in one rollback-safe
// transaction after runtime validation. Failed fetch never changes a cache.
func (s OISDBlocklistSource) Fetch(ctx context.Context) (BlocklistReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 300*time.Second)
	defer cancel()
	transport := s.Transport
	if transport == nil {
		tr := s.transport()
		defer tr.CloseIdleConnections()
		transport = tr
	}
	client := &http.Client{Transport: transport, CheckRedirect: validOISDRedirect}
	req, e := http.NewRequestWithContext(ctx, "GET", securitypolicy.ListURL, nil)
	if e != nil {
		return BlocklistReceipt{}, e
	}
	req.Header.Set("Accept", "text/plain, application/octet-stream")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "Onyx-Panel/OISD")
	resp, e := client.Do(req)
	if e != nil {
		return BlocklistReceipt{}, errors.New("Не удалось скачать блоклист.")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > MaxOISDBytes || resp.ContentLength >= 0 && resp.ContentLength < MinOISDBytes || resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity" {
		return BlocklistReceipt{}, errors.New("Блоклист недоступен или имеет недопустимый размер.")
	}
	raw, e := io.ReadAll(io.LimitReader(&dnsContextReader{ctx: ctx, r: resp.Body}, MaxOISDBytes+1))
	if e != nil || ctx.Err() != nil {
		return BlocklistReceipt{}, errors.New("Загрузка блоклиста прервана.")
	}
	if len(raw) < MinOISDBytes || len(raw) > MaxOISDBytes || resp.ContentLength >= 0 && int64(len(raw)) != resp.ContentLength {
		return BlocklistReceipt{}, errors.New("Блоклист подозрительно короткий или слишком большой — отказ.")
	}
	list, e := securitypolicy.ParseList(bytes.NewReader(raw))
	if e != nil || len(list.Deny) < MinOISDRules {
		return BlocklistReceipt{}, errors.New("Блоклист не содержит ожидаемого количества корректных доменов.")
	}
	// A source with a giant exception list that cancels literally every deny is
	// not a meaningful blocklist; refuse unexpectedly empty effective rules.
	allowed := map[string]bool{}
	for _, d := range list.Allow {
		allowed[d] = true
	}
	effective := 0
	for _, d := range list.Deny {
		if !allowed[d] {
			effective++
		}
	}
	if effective < MinOISDRules {
		return BlocklistReceipt{}, errors.New("Блоклист не содержит ожидаемых блокирующих правил.")
	}
	sum := sha256.Sum256(raw)
	return BlocklistReceipt{Raw: raw, List: list, SHA256: hex.EncodeToString(sum[:]), FetchedAt: s.now()}, nil
}

type dnsContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *dnsContextReader) Read(b []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(b)
}

// FetchBlocklist implements app.FixtureBlocklistSource without importing app.
func (s OISDBlocklistSource) FetchBlocklist(ctx context.Context) ([]byte, error) {
	v, e := s.Fetch(ctx)
	if e != nil {
		return nil, e
	}
	return v.Raw, nil
}
