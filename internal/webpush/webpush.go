// Package webpush implements Onyx's empty-payload VAPID Web Push, without
// network activity unless the caller explicitly supplies a delivery client.
package webpush

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const Contact = "mailto:onyx-panel@users.noreply.github.com"
const MaxSubscriptions = 500
const jwtTTL = 12 * time.Hour

type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }
func invalid(s string) error             { return &ValidationError{s} }

type Keys struct {
	P256DH string `json:"p256dh"`
	Auth   string `json:"auth"`
}
type Subscription struct {
	Endpoint string `json:"endpoint"`
	Keys     Keys   `json:"keys"`
	Created  int64  `json:"created"`
}
type filePublic struct {
	Public  string `json:"public"`
	Created int64  `json:"created"`
}
type Store struct {
	Root  string
	Clock func() time.Time
}

func New(root string, clock func() time.Time) *Store { return &Store{root, clock} }
func (s *Store) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}
func (s *Store) path(name string) string { return filepath.Join(s.Root, name) }
func (s *Store) lock(fn func() error) error {
	if s == nil || s.Root == "" || !filepath.IsAbs(s.Root) {
		return errors.New("invalid push state directory")
	}
	return store.WithLock(s.path("push-state.lock"), fn)
}
func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func decode(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n\t ") {
		return nil, errors.New("invalid base64")
	}
	if strings.HasSuffix(s, "=") {
		return base64.URLEncoding.Strict().DecodeString(s)
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}
func publicKey(k *ecdsa.PrivateKey) string {
	return encode(elliptic.Marshal(elliptic.P256(), k.X, k.Y))
}
func readSecure(path string, max int64) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: e}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > max {
		return nil, errors.New("invalid push state file")
	}
	if st.Mode().Perm()&0077 != 0 {
		if e = f.Chmod(0600); e != nil {
			return nil, e
		}
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, errors.New("invalid push state size")
	}
	return b, nil
}
func readPrivate(path string) ([]byte, error) { return readSecure(path, 8192) }

func parsePrivate(b []byte) (*ecdsa.PrivateKey, error) {
	p, rest := pem.Decode(b)
	if p == nil || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("invalid VAPID PEM")
	}
	var k *ecdsa.PrivateKey
	if p.Type == "EC PRIVATE KEY" {
		var e error
		k, e = x509.ParseECPrivateKey(p.Bytes)
		if e != nil {
			return nil, errors.New("invalid VAPID key")
		}
	} else if p.Type == "PRIVATE KEY" {
		v, e := x509.ParsePKCS8PrivateKey(p.Bytes)
		if e != nil {
			return nil, errors.New("invalid VAPID key")
		}
		k, _ = v.(*ecdsa.PrivateKey)
	}
	if k == nil || k.Curve != elliptic.P256() || !k.Curve.IsOnCurve(k.X, k.Y) {
		return nil, errors.New("VAPID key must be P-256")
	}
	return k, nil
}
func createPrivate(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, e := os.CreateTemp(dir, ".push-vapid-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = os.Link(tmp, path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (s *Store) keysLocked() (*ecdsa.PrivateKey, error) {
	path, pubPath := s.path("push-vapid.pem"), s.path("push-vapid.json")
	b, e := readPrivate(path)
	var key *ecdsa.PrivateKey
	if os.IsNotExist(e) {
		if _, pe := os.Lstat(pubPath); !os.IsNotExist(pe) {
			return nil, errors.New("VAPID public record exists without private key")
		}
		key, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return nil, e
		}
		der, e := x509.MarshalECPrivateKey(key)
		if e != nil {
			return nil, e
		}
		if e = createPrivate(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})); e != nil {
			return nil, e
		}
	} else if e != nil {
		return nil, e
	} else {
		key, e = parsePrivate(b)
		if e != nil {
			return nil, e
		}
	}
	expected := publicKey(key)
	var rec filePublic
	pe := store.ReadJSON(pubPath, &rec)
	if os.IsNotExist(pe) {
		if e = store.AtomicJSON(pubPath, filePublic{expected, s.now().Unix()}); e != nil {
			return nil, e
		}
	} else if pe != nil || rec.Public != expected {
		return nil, errors.New("VAPID public/private records disagree")
	}
	return key, nil
}
func (s *Store) PublicKey() (string, error) {
	var p string
	e := s.lock(func() error {
		k, e := s.keysLocked()
		if e != nil {
			return e
		}
		p = publicKey(k)
		return nil
	})
	return p, e
}

var hostRE = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func publicIP(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.88.99.0/24", "198.18.0.0/15", "192.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001:10::/28", "2001:2::/48", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "::/96", "100::/64", "2001::/23", "3fff::/20", "fec0::/10"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return false
		}
	}
	return true
}

// Endpoint validates syntax only; native delivery also resolves and pins a public IP.
func Endpoint(raw string) (*url.URL, error) {
	if len(raw) > 4096 || len(raw) < 10 || strings.ContainsAny(raw, "\r\n\t \\\x00") {
		return nil, invalid("Некорректный HTTPS-эндпоинт push.")
	}
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil || u.Fragment != "" || u.Path == "" || u.Path == "/" || u.Port() != "" && u.Port() != "443" {
		return nil, invalid("Подписка push должна использовать HTTPS-эндпоинт.")
	}
	host := strings.ToLower(u.Hostname())
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Zone() != "" || !publicIP(ip) {
			return nil, invalid("Недопустимый адрес push.")
		}
	} else if len(host) > 253 || !hostRE.MatchString(host) || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".home") || strings.HasSuffix(host, ".test") || strings.HasSuffix(host, ".invalid") {
		return nil, invalid("Недопустимый адрес push.")
	}
	return u, nil
}
func Validate(raw string, keys Keys) (Keys, error) {
	if _, e := Endpoint(raw); e != nil {
		return Keys{}, e
	}
	point, e := decode(keys.P256DH)
	if e != nil || len(point) != 65 || point[0] != 4 {
		return Keys{}, invalid("Некорректный ключ push p256dh.")
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), point)
	if x == nil || y == nil {
		return Keys{}, invalid("Некорректный ключ push p256dh.")
	}
	auth, e := decode(keys.Auth)
	if e != nil || len(auth) != 16 {
		return Keys{}, invalid("Некорректный ключ push auth.")
	}
	return Keys{encode(point), encode(auth)}, nil
}
func ParseKeys(raw string) (Keys, error) {
	if len(raw) > 2048 {
		return Keys{}, invalid("Некорректные ключи push.")
	}
	var k Keys
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&k); e != nil {
		return Keys{}, invalid("Некорректные ключи push.")
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return Keys{}, invalid("Некорректные ключи push.")
	}
	return k, nil
}
func (s *Store) loadSubs() ([]Subscription, error) {
	b, e := readSecure(s.path("push-subscriptions.json"), 4<<20)
	if os.IsNotExist(e) {
		return []Subscription{}, nil
	}
	if e != nil {
		return nil, errors.New("invalid push subscription registry")
	}
	var a []Subscription
	if e = json.Unmarshal(b, &a); e != nil || a == nil || len(a) > MaxSubscriptions {
		return nil, errors.New("invalid push subscription registry")
	}
	return a, nil
}

func (s *Store) Subscribe(endpoint string, keys Keys) error {
	k, e := Validate(endpoint, keys)
	if e != nil {
		return e
	}
	return s.lock(func() error {
		if _, e := s.keysLocked(); e != nil {
			return e
		}
		a, e := s.loadSubs()
		if e != nil {
			return e
		}
		out := make([]Subscription, 0, len(a)+1)
		for _, v := range a {
			if v.Endpoint != endpoint {
				out = append(out, v)
			}
		}
		out = append(out, Subscription{endpoint, k, s.now().Unix()})
		if len(out) > MaxSubscriptions {
			out = out[len(out)-MaxSubscriptions:]
		}
		return store.AtomicJSON(s.path("push-subscriptions.json"), out)
	})
}
func (s *Store) Unsubscribe(endpoint string) error {
	if _, e := Endpoint(endpoint); e != nil {
		return e
	}
	return s.lock(func() error {
		a, e := s.loadSubs()
		if e != nil {
			return e
		}
		out := make([]Subscription, 0, len(a))
		for _, v := range a {
			if v.Endpoint != endpoint {
				out = append(out, v)
			}
		}
		return store.AtomicJSON(s.path("push-subscriptions.json"), out)
	})
}
func (s *Store) Subscriptions() ([]Subscription, error) {
	var a []Subscription
	e := s.lock(func() error { var err error; a, err = s.loadSubs(); return err })
	return a, e
}

type jwtClaims struct {
	Audience string `json:"aud"`
	Expires  int64  `json:"exp"`
	Subject  string `json:"sub"`
}

func jwt(k *ecdsa.PrivateKey, audience string, now time.Time) (string, error) {
	head := encode([]byte(`{"typ":"JWT","alg":"ES256"}`))
	b, e := json.Marshal(jwtClaims{audience, now.Add(jwtTTL).Unix(), Contact})
	if e != nil {
		return "", e
	}
	body := head + "." + encode(b)
	digest := sha256.Sum256([]byte(body))
	r, s, e := ecdsa.Sign(rand.Reader, k, digest[:])
	if e != nil {
		return "", e
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return body + "." + encode(sig), nil
}
func audience(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host
}
func (s *Store) PingRequest(ctx context.Context, sub Subscription) (*http.Request, error) {
	u, e := Endpoint(sub.Endpoint)
	if e != nil {
		return nil, e
	}
	if _, e = Validate(sub.Endpoint, sub.Keys); e != nil {
		return nil, e
	}
	var token, key string
	e = s.lock(func() error {
		k, e := s.keysLocked()
		if e != nil {
			return e
		}
		key = publicKey(k)
		token, e = jwt(k, audience(u), s.now())
		return e
	})
	if e != nil {
		return nil, e
	}
	r, e := http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, http.NoBody)
	if e != nil {
		return nil, errors.New("invalid push request")
	}
	r.Header.Set("TTL", "120")
	r.Header.Set("Urgency", "normal")
	r.Header.Set("Authorization", "vapid t="+token+", k="+key)
	r.Header.Set("Content-Length", "0")
	r.ContentLength = 0
	return r, nil
}
