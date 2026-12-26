package app

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const fluxYandexAPI = "https://cloud-api.yandex.net/v1/disk"
const fluxMailAPI = "https://cloud.mail.ru/api/v2"
const fluxFolder = "/OnyxPanel-OpenFlux"
const fluxMailUA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

var fluxSafeToken = regexp.MustCompile(`^[A-Za-z0-9_.-]{20,}$`)
var fluxSlug = regexp.MustCompile(`[^a-z0-9]+`)
var fluxDigest = regexp.MustCompile(`^[A-F0-9]{40}$`)

type NativeOpenFluxProvider struct {
	Dir string
	// Transport injection is for trusted testing only; nil uses pinned public DNS.
	Transport http.RoundTripper
	Resolve   nodes.Resolver
	Clock     func() time.Time
	Sleep     func(context.Context, time.Duration) error
	mu        sync.Mutex
}

func NewNativeOpenFluxProvider(dir string) *NativeOpenFluxProvider {
	return &NativeOpenFluxProvider{Dir: dir}
}

var _ OpenFluxProvider = (*NativeOpenFluxProvider)(nil)

func (p *NativeOpenFluxProvider) now() time.Time {
	if p.Clock != nil {
		return p.Clock()
	}
	return time.Now()
}
func (p *NativeOpenFluxProvider) pause(ctx context.Context, d time.Duration) error {
	if p.Sleep != nil {
		return p.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
func fluxDomain(h, root string) bool { return h == root || strings.HasSuffix(h, "."+root) }
func fluxProviderHost(h string) bool {
	h = strings.ToLower(h)
	return fluxDomain(h, "yandex.ru") || fluxDomain(h, "yandex.com") || fluxDomain(h, "yandex.net") || fluxDomain(h, "mail.ru")
}
func fluxURL(raw string, allowed func(string) bool) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") || !allowed(strings.ToLower(u.Hostname())) || len(raw) > 8192 {
		return nil, errors.New("OpenFlux destination rejected")
	}
	return u, nil
}
func (p *NativeOpenFluxProvider) transport() http.RoundTripper {
	if p.Transport != nil {
		return p.Transport
	}
	resolver := nodes.NewClient(nil, p.Resolve)
	dial := net.Dialer{Timeout: 10 * time.Second}
	return &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: 64 << 10, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, port, e := net.SplitHostPort(addr)
		if e != nil || port != "443" || !fluxProviderHost(h) {
			return nil, errors.New("provider destination rejected")
		}
		ips, e := resolver.ResolvePublic(ctx, h)
		if e != nil {
			return nil, errors.New("provider DNS rejected")
		}
		for _, ip := range ips {
			c, e := dial.DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
			if e == nil {
				return c, nil
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, errors.New("provider connection failed")
	}}
}

type fluxHTTPError int

func (e fluxHTTPError) Error() string { return fmt.Sprintf("OpenFlux provider HTTP %d", int(e)) }
func (p *NativeOpenFluxProvider) call(ctx context.Context, method, raw, auth, ct string, body []byte, allowed func(string) bool, health bool, timeout time.Duration) (int, []byte, error) {
	if _, e := fluxURL(raw, allowed); e != nil {
		return 0, nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, method, raw, bytes.NewReader(body))
	if e != nil {
		return 0, nil, errors.New("OpenFlux invalid request")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Onyx-Panel OpenFlux watchdog")
	if fluxDomain(req.URL.Hostname(), "mail.ru") {
		req.Header.Set("User-Agent", fluxMailUA)
		req.Header.Set("Referer", "https://cloud.mail.ru/")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	client := &http.Client{Transport: p.transport(), CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if !health || len(via) > 4 {
			return http.ErrUseLastResponse
		}
		if _, e := fluxURL(r.URL.String(), allowed); e != nil {
			return errors.New("unsafe provider redirect")
		}
		return nil
	}}
	res, e := client.Do(req)
	if e != nil {
		return 0, nil, errors.New("OpenFlux provider unavailable")
	}
	defer res.Body.Close()
	if health {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return res.StatusCode, nil, nil
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return res.StatusCode, nil, fluxHTTPError(res.StatusCode)
	}
	const capBytes = 2 << 20
	if res.ContentLength > capBytes {
		return 0, nil, errors.New("OpenFlux response too large")
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, capBytes+1))
	if e != nil || len(b) > capBytes {
		return 0, nil, errors.New("OpenFlux response invalid")
	}
	return res.StatusCode, b, nil
}
func fluxExact(host string) func(string) bool { return func(h string) bool { return h == host } }
func fluxQuery(raw string, q url.Values) string {
	if len(q) == 0 {
		return raw
	}
	return raw + "?" + q.Encode()
}
func fluxObject(b []byte) (store.Document, error) {
	if len(bytes.TrimSpace(b)) == 0 {
		return store.Document{}, nil
	}
	var v store.Document
	if json.Unmarshal(b, &v) != nil || v == nil {
		return nil, errors.New("OpenFlux malformed provider response")
	}
	return v, nil
}
func (p *NativeOpenFluxProvider) CheckDocument(ctx context.Context, value, provider string) (openflux.Check, error) {
	provider, err := openflux.CleanTransport(provider)
	if err != nil {
		return openflux.Check{}, err
	}
	return openflux.CheckDocument(ctx, value, provider, func(ctx context.Context, raw string, d time.Duration) (int, error) {
		allowed := func(h string) bool {
			return h == "cloud-api.yandex.net" || fluxDomain(h, "yandex.ru") || fluxDomain(h, "yandex.com")
		}
		if provider == "mailru" {
			allowed = func(h string) bool { return h == "cloud.mail.ru" }
		}
		code, _, e := p.call(ctx, "GET", raw, "", "", nil, allowed, true, d)
		return code, e
	})
}
func (p *NativeOpenFluxProvider) privateDir() error {
	if !filepath.IsAbs(p.Dir) {
		return errors.New("OpenFlux private directory required")
	}
	if e := os.MkdirAll(p.Dir, 0700); e != nil {
		return errors.New("OpenFlux private directory unavailable")
	}
	st, e := os.Lstat(p.Dir)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return errors.New("OpenFlux directory is not private")
	}
	if stat, ok := st.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Geteuid()) {
		return errors.New("OpenFlux directory ownership rejected")
	}
	return nil
}
func (p *NativeOpenFluxProvider) read(name string) ([]byte, error) {
	if e := p.privateDir(); e != nil {
		return nil, e
	}
	fd, e := syscall.Open(filepath.Join(p.Dir, name), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 32768 {
		return nil, errors.New("OpenFlux private state rejected")
	}
	if stat, ok := st.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("OpenFlux credential ownership rejected")
	}
	return io.ReadAll(io.LimitReader(f, 32769))
}
func (p *NativeOpenFluxProvider) write(name string, b []byte) error {
	if e := p.privateDir(); e != nil {
		return e
	}
	target := filepath.Join(p.Dir, name)
	if st, e := os.Lstat(target); e == nil && !st.Mode().IsRegular() {
		return errors.New("OpenFlux unsafe state target")
	} else if e != nil && !os.IsNotExist(e) {
		return errors.New("OpenFlux state unavailable")
	}
	f, e := os.CreateTemp(p.Dir, ".provider-")
	if e != nil {
		return errors.New("OpenFlux credential write failed")
	}
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e == nil {
		e = os.Rename(f.Name(), target)
	}
	if e == nil {
		d, er := os.Open(p.Dir)
		if er != nil {
			return er
		}
		defer d.Close()
		e = d.Sync()
	}
	if e != nil {
		return errors.New("OpenFlux credential write failed")
	}
	return nil
}
func fluxName(name, ext string) (string, error) {
	name, e := openflux.CleanName(name)
	if e != nil {
		return "", e
	}
	slug := strings.Trim(fluxSlug.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if slug == "" {
		slug = "openflux"
	}
	var b [3]byte
	if _, e = rand.Read(b[:]); e != nil {
		return "", e
	}
	return slug + "-" + hex.EncodeToString(b[:]) + ext, nil
}
func (p *NativeOpenFluxProvider) yandex(ctx context.Context, token, method, path string, q url.Values) (store.Document, error) {
	code, b, e := p.call(ctx, method, fluxQuery(fluxYandexAPI+path, q), "OAuth "+token, "", nil, fluxExact("cloud-api.yandex.net"), false, 20*time.Second)
	if code == 409 && method == "PUT" && path == "/resources" && q.Get("path") == "disk:"+fluxFolder {
		return store.Document{}, nil
	}
	if e != nil {
		return nil, e
	}
	return fluxObject(b)
}
func (p *NativeOpenFluxProvider) createYandex(ctx context.Context, r OpenFluxProviderRequest) (OpenFluxProviderResult, error) {
	token := strings.TrimSpace(r.Token)
	if token != "" {
		if len(token) > 2048 || !fluxSafeToken.MatchString(token) {
			return OpenFluxProviderResult{}, errors.New("Invalid Yandex OAuth token")
		}
		if _, e := p.yandex(ctx, token, "GET", "/", nil); e != nil {
			return OpenFluxProviderResult{}, e
		}
		if e := p.write("yandex-token", []byte(token+"\n")); e != nil {
			return OpenFluxProviderResult{}, e
		}
	} else {
		b, e := p.read("yandex-token")
		if e != nil {
			return OpenFluxProviderResult{}, errors.New("Yandex account disconnected")
		}
		token = strings.TrimSpace(string(b))
		if len(token) > 2048 || !fluxSafeToken.MatchString(token) {
			return OpenFluxProviderResult{}, errors.New("Invalid saved token")
		}
	}
	filename, e := fluxName(r.Name, ".txt")
	if e != nil {
		return OpenFluxProviderResult{}, e
	}
	path := "disk:" + fluxFolder + "/" + filename
	q := url.Values{"path": {path}}
	if _, e = p.yandex(ctx, token, "PUT", "/resources", url.Values{"path": {"disk:" + fluxFolder}}); e != nil {
		return OpenFluxProviderResult{}, e
	}
	upload, e := p.yandex(ctx, token, "GET", "/resources/upload", url.Values{"path": {path}, "overwrite": {"true"}})
	if e != nil {
		return OpenFluxProviderResult{}, e
	}
	payload := []byte("Onyx Panel OpenFlux document. Created " + p.now().UTC().Format("2006-01-02 15:04 UTC") + ". Do not edit.\n")
	_, _, e = p.call(ctx, "PUT", store.String(upload["href"]), "", "text/plain; charset=utf-8", payload, func(h string) bool { return fluxDomain(h, "yandex.net") }, false, 30*time.Second)
	if e != nil {
		return OpenFluxProviderResult{}, e
	}
	if _, e = p.yandex(ctx, token, "PUT", "/resources/publish", q); e != nil {
		return OpenFluxProviderResult{}, e
	}
	q.Set("fields", "public_url")
	for i := 0; i < 5; i++ {
		meta, e := p.yandex(ctx, token, "GET", "/resources", q)
		if e != nil {
			return OpenFluxProviderResult{}, e
		}
		raw := store.String(meta["public_url"])
		if raw != "" {
			u, e := url.Parse(raw)
			if e == nil && (u.Hostname() == "yadi.sk" || u.Hostname() == "www.yadi.sk") && u.User == nil && u.Fragment == "" && (u.Port() == "" || u.Port() == "443") && u.Scheme == "https" {
				u.Host = "disk.yandex.ru"
				raw = u.String()
			}
			value, e := openflux.ValidateURL(raw, "yandex")
			return OpenFluxProviderResult{URL: value}, e
		}
		if i < 4 {
			if e = p.pause(ctx, time.Duration(i+1)*time.Second); e != nil {
				return OpenFluxProviderResult{}, e
			}
		}
	}
	return OpenFluxProviderResult{}, errors.New("Yandex publication not confirmed")
}

type fluxMailCredentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Access   string `json:"access_token"`
	Refresh  string `json:"refresh_token"`
	Expires  int64  `json:"expires_at"`
}

func (p *NativeOpenFluxProvider) loadMail() (fluxMailCredentials, error) {
	var v fluxMailCredentials
	b, e := p.read("mailru-credentials")
	if e != nil {
		return v, e
	}
	if json.Unmarshal(b, &v) != nil || v.Email == "" || v.Password == "" {
		return v, errors.New("Mail.ru account disconnected")
	}
	return v, nil
}
func (p *NativeOpenFluxProvider) mailGrant(ctx context.Context, v fluxMailCredentials, refresh bool) (fluxMailCredentials, OpenFluxProviderResult, error) {
	q := url.Values{"client_id": {"cloud-win"}}
	if refresh && v.Refresh != "" {
		q.Set("grant_type", "refresh_token")
		q.Set("refresh_token", v.Refresh)
	} else {
		q.Set("grant_type", "password")
		q.Set("username", v.Email)
		q.Set("password", v.Password)
	}
	_, b, e := p.call(ctx, "POST", "https://o2.mail.ru/token", "", "application/x-www-form-urlencoded", []byte(q.Encode()), fluxExact("o2.mail.ru"), false, 30*time.Second)
	if e != nil {
		return v, OpenFluxProviderResult{}, e
	}
	obj, e := fluxObject(b)
	if e != nil {
		return v, OpenFluxProviderResult{}, e
	}
	access := store.String(obj["access_token"])
	if access == "" {
		// Only return a provider-supplied challenge; no automated solving or retry.
		if tok := store.String(obj["captcha_token"]); tok != "" && len(tok) <= 4096 {
			img, e := base64.StdEncoding.DecodeString(strings.TrimPrefix(store.String(obj["captcha_image"]), "data:image/jpeg;base64,"))
			if e == nil && len(img) >= 3 && len(img) <= 512<<10 && bytes.Equal(img[:3], []byte{255, 216, 255}) {
				return v, OpenFluxProviderResult{NeedCaptcha: true, CaptchaImage: img, CaptchaToken: tok}, nil
			}
		}
		return v, OpenFluxProviderResult{}, errors.New("Mail.ru OAuth authorization rejected")
	}
	if len(access) > 4096 {
		return v, OpenFluxProviderResult{}, errors.New("Mail.ru invalid token")
	}
	v.Access = access
	if s := store.String(obj["refresh_token"]); s != "" {
		if len(s) > 4096 {
			return v, OpenFluxProviderResult{}, errors.New("Mail.ru invalid refresh token")
		}
		v.Refresh = s
	}
	exp := store.Integer(obj["expires_in"])
	v.Expires = 0
	if exp > 0 {
		if exp > 31536000 {
			exp = 31536000
		}
		v.Expires = p.now().Unix() + exp - 300
	}
	out, e := json.Marshal(v)
	if e == nil {
		e = p.write("mailru-credentials", append(out, '\n'))
	}
	return v, OpenFluxProviderResult{}, e
}
func (p *NativeOpenFluxProvider) mailToken(ctx context.Context, force bool) (fluxMailCredentials, OpenFluxProviderResult, error) {
	v, e := p.loadMail()
	if e != nil {
		return v, OpenFluxProviderResult{}, e
	}
	if !force && v.Access != "" && (v.Expires == 0 || v.Expires-60 > p.now().Unix()) {
		return v, OpenFluxProviderResult{}, nil
	}
	return p.mailGrant(ctx, v, true)
}
func (p *NativeOpenFluxProvider) mailConnect(ctx context.Context, r OpenFluxProviderRequest) (OpenFluxProviderResult, error) {
	if !strings.Contains(r.Email, "@") || len(r.Email) > 320 || r.Password == "" || len(r.Password) > 4096 || strings.ContainsAny(r.Email, "\r\n\x00") {
		return OpenFluxProviderResult{}, errors.New("Mail.ru application password required")
	}
	v, ch, e := p.mailGrant(ctx, fluxMailCredentials{Email: strings.TrimSpace(r.Email), Password: r.Password}, false)
	if e != nil || ch.NeedCaptcha {
		return ch, e
	}
	return OpenFluxProviderResult{Connected: true, Email: v.Email}, nil
}
func (p *NativeOpenFluxProvider) mailCall(ctx context.Context, cmd string, data url.Values) (any, OpenFluxProviderResult, error) {
	for i := 0; i < 2; i++ {
		v, ch, e := p.mailToken(ctx, i > 0)
		if e != nil || ch.NeedCaptcha {
			return nil, ch, e
		}
		q := url.Values{"api": {"2"}, "access_token": {v.Access}, "client_id": {"cloud-win"}}
		code, b, e := p.call(ctx, "POST", fluxQuery(fluxMailAPI+"/"+cmd, q), "", "application/x-www-form-urlencoded", []byte(data.Encode()), fluxExact("cloud.mail.ru"), false, 30*time.Second)
		if code == 401 || code == 403 {
			continue
		}
		if e != nil {
			return nil, ch, e
		}
		obj, e := fluxObject(b)
		if e != nil {
			return nil, ch, e
		}
		status := store.Integer(obj["status"])
		if status == 401 || status == 403 {
			continue
		}
		if status != 200 {
			return nil, ch, fluxHTTPError(status)
		}
		return obj["body"], ch, nil
	}
	return nil, OpenFluxProviderResult{}, errors.New("Mail.ru authorization rejected")
}
func fluxDOCX() ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	parts := []struct{ name, xml string }{
		{"[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`},
		{"_rels/.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Onyx Panel OpenFlux document. Do not edit.</w:t></w:r></w:p></w:body></w:document>`},
	}
	for _, part := range parts {
		w, e := z.Create(part.name)
		if e != nil {
			return nil, e
		}
		if _, e = io.WriteString(w, part.xml); e != nil {
			return nil, e
		}
	}
	if e := z.Close(); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}
func (p *NativeOpenFluxProvider) createMail(ctx context.Context, r OpenFluxProviderRequest) (OpenFluxProviderResult, error) {
	if r.Email != "" || r.Password != "" {
		ch, e := p.mailConnect(ctx, r)
		if e != nil || ch.NeedCaptcha {
			return ch, e
		}
	}
	filename, e := fluxName(r.Name, ".docx")
	if e != nil {
		return OpenFluxProviderResult{}, e
	}
	home := fluxFolder + "/" + filename
	_, ch, e := p.mailCall(ctx, "folder/add", url.Values{"home": {fluxFolder}})
	if ch.NeedCaptcha {
		return ch, nil
	}
	if e != nil && e != fluxHTTPError(409) {
		return ch, e
	}
	_, raw, e := p.call(ctx, "GET", "https://dispatcher.cloud.mail.ru/u", "", "", nil, fluxExact("dispatcher.cloud.mail.ru"), false, 30*time.Second)
	if e != nil {
		return ch, e
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return ch, errors.New("Mail.ru dispatcher returned no upload URL")
	}
	allowed := func(h string) bool { return fluxDomain(h, "cloud.mail.ru") }
	u, e := fluxURL(fields[0], allowed)
	if e != nil {
		return ch, e
	}
	payload, e := fluxDOCX()
	if e != nil {
		return ch, e
	}
	var digest string
	for i := 0; i < 2; i++ {
		v, ch, e := p.mailToken(ctx, i > 0)
		if e != nil || ch.NeedCaptcha {
			return ch, e
		}
		q := u.Query()
		q.Set("client_id", "cloud-win")
		q.Set("token", v.Access)
		u.RawQuery = q.Encode()
		code, b, e := p.call(ctx, "PUT", u.String(), "", "application/octet-stream", payload, allowed, false, 120*time.Second)
		if code == 403 || code == 401 {
			continue
		}
		if e != nil {
			return ch, e
		}
		digest = strings.TrimSpace(string(b))
		break
	}
	if !fluxDigest.MatchString(digest) {
		return ch, errors.New("Mail.ru upload not confirmed")
	}
	_, ch, e = p.mailCall(ctx, "file/add", url.Values{"home": {home}, "hash": {digest}, "size": {fmt.Sprint(len(payload))}, "conflict": {"rename"}})
	if e != nil || ch.NeedCaptcha {
		return ch, e
	}
	link, ch, e := p.mailCall(ctx, "file/publish", url.Values{"home": {home}})
	if e != nil || ch.NeedCaptcha {
		return ch, e
	}
	value, e := openflux.ValidateURL("https://cloud.mail.ru/public/"+strings.TrimLeft(strings.TrimSpace(store.String(link)), "/"), "mailru")
	return OpenFluxProviderResult{URL: value}, e
}
func (p *NativeOpenFluxProvider) OpenFluxOperation(ctx context.Context, r OpenFluxProviderRequest) (OpenFluxProviderResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	provider, e := openflux.CleanTransport(r.Provider)
	if e != nil {
		return OpenFluxProviderResult{}, e
	}
	r.Provider = provider
	if r.Operation == "check-document" {
		check, err := p.CheckDocument(ctx, r.URL, provider)
		return OpenFluxProviderResult{Status: check.Status}, err
	}
	// Serialize credential mutations and workflows so disconnect cannot race a refresh.
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return OpenFluxProviderResult{}, e
	}
	if provider == "mailru" {
		switch r.Operation {
		case "mailru-connect":
			return p.mailConnect(ctx, r)
		case "mailru-status":
			v, ch, e := p.mailToken(ctx, false)
			if e != nil {
				return OpenFluxProviderResult{}, nil
			}
			if ch.NeedCaptcha {
				return OpenFluxProviderResult{}, nil
			}
			return OpenFluxProviderResult{Connected: true, Email: v.Email}, nil
		case "mailru-disconnect":
			if e := p.privateDir(); e != nil {
				return OpenFluxProviderResult{}, e
			}
			for _, n := range []string{"mailru-credentials", "mailru-cookies", "mailru-session"} {
				if e := os.Remove(filepath.Join(p.Dir, n)); e != nil && !os.IsNotExist(e) {
					return OpenFluxProviderResult{}, errors.New("Mail.ru disconnect failed")
				}
			}
			return OpenFluxProviderResult{}, nil
		case "create-document":
			return p.createMail(ctx, r)
		}
	} else if r.Operation == "create-document" {
		return p.createYandex(ctx, r)
	}
	return OpenFluxProviderResult{}, errors.New("unsupported OpenFlux provider operation")
}
