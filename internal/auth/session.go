package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	RoleAdmin    = "admin"
	RoleObserver = "observer"
	SessionTTL   = 24 * time.Hour
)

type Sessions struct {
	mu  sync.RWMutex
	key [32]byte
}

func NewSessions(key []byte) (*Sessions, error) {
	if len(key) != 32 {
		return nil, errors.New("session key must contain 32 bytes")
	}
	s := new(Sessions)
	copy(s.key[:], key)
	return s, nil
}

func (s *Sessions) mac(value string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := hmac.New(sha256.New, s.key[:])
	_, _ = m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *Sessions) Issue(role string, now time.Time) (string, error) {
	return s.issue(role, "", now)
}

// IssueBoundObserver signs the current observer credential revision. Unbound
// legacy observer cookies must not authorize requests in the application.
func (s *Sessions) IssueBoundObserver(binding string, now time.Time) (string, error) {
	if len(binding) != 32 {
		return "", errors.New("invalid observer binding")
	}
	if _, err := hex.DecodeString(binding); err != nil {
		return "", err
	}
	return s.issue(RoleObserver, binding, now)
}
func (s *Sessions) issue(role, binding string, now time.Time) (string, error) {
	if role != RoleAdmin && role != RoleObserver {
		return "", errors.New("invalid session role")
	}
	if now.Unix() < 0 {
		return "", errors.New("invalid session time")
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	payload := fmt.Sprintf("%d-%s-%s", now.Unix(), hex.EncodeToString(nonce), role)
	if binding != "" {
		payload += "-" + binding
	}
	return payload + "." + s.mac(payload), nil
}

// Verify verifies legacy session integrity without consulting account state.
// Application authorization uses VerifyClaims and revalidates observer binding.
func (s *Sessions) Verify(sid string, now time.Time) (string, bool) {
	role, _, ok := s.VerifyClaims(sid, now)
	return role, ok
}
func (s *Sessions) VerifyClaims(sid string, now time.Time) (role, binding string, ok bool) {
	if len(sid) < 98 || len(sid) > 160 {
		return "", "", false
	}
	payload, mac, ok := strings.Cut(sid, ".")
	if !ok || len(mac) != 64 || !hmac.Equal([]byte(s.mac(payload)), []byte(mac)) {
		return "", "", false
	}
	parts := strings.Split(payload, "-")
	if len(parts) < 2 || len(parts) > 4 {
		return "", "", false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || issued < 0 || issued > now.Unix() || now.Sub(time.Unix(issued, 0)) >= SessionTTL {
		return "", "", false
	}
	if len(parts[1]) != 32 {
		return "", "", false
	}
	if _, err := hex.DecodeString(parts[1]); err != nil {
		return "", "", false
	}
	role = RoleAdmin
	if len(parts) >= 3 {
		role = parts[2]
		if role != RoleAdmin && role != RoleObserver {
			return "", "", false
		}
	}
	if len(parts) == 4 {
		if role != RoleObserver || len(parts[3]) != 32 {
			return "", "", false
		}
		if _, err := hex.DecodeString(parts[3]); err != nil {
			return "", "", false
		}
		binding = parts[3]
	}
	return role, binding, true
}

func (s *Sessions) CSRF(sid string) string {
	if sid == "" {
		return ""
	}
	return s.mac("csrf:" + sid)
}

func (s *Sessions) ValidateCSRF(sid, token string) bool {
	// An unauthenticated request with two empty strings must never pass.
	return sid != "" && len(token) == 64 && hmac.Equal([]byte(token), []byte(s.CSRF(sid)))
}

// Cookie scopes the signed session to the panel path. Go uses Max-Age=0
// (omitted) for zero MaxAge, so deletion is explicitly expressed as -1.
func Cookie(path, sid string, maxAge int, secure bool) *http.Cookie {
	if path == "" {
		path = "/"
	}
	if maxAge == 0 {
		maxAge = -1
	}
	return &http.Cookie{Name: "sid", Value: sid, Path: path, MaxAge: maxAge, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode}
}

// ClientID uses X-Forwarded-For as injected by the trusted local reverse proxy
// only. Never call with trustProxy=true on an externally reachable listener.
func ClientID(r *http.Request, trustProxy bool) string {
	candidate := r.RemoteAddr
	if host, _, err := net.SplitHostPort(candidate); err == nil {
		candidate = host
	}
	if trustProxy && r.Header.Get("X-Forwarded-For") != "" {
		parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
		candidate = strings.TrimSpace(parts[len(parts)-1])
	}
	if ip := net.ParseIP(candidate); ip != nil {
		return ip.String()
	}
	return "unknown"
}

// SecureRequest trusts the forwarded protocol only when the caller has
// verified the immediate upstream proxy. Direct TLS always sets Secure.
func SecureRequest(r *http.Request, trustProxy bool) bool {
	return r.TLS != nil || (trustProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"))
}

// Rotate replaces the in-memory session key atomically after the new private
// key has been written to a trusted state directory.
func (s *Sessions) Rotate(path string) error {
	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := writePrivate(path, fresh); err != nil {
		return err
	}
	copy(s.key[:], fresh)
	return nil
}

// LoadOrCreateSessionKey reads the exact legacy binary key (32 bytes).
// Missing keys are created exclusively; malformed existing keys fail closed.
func LoadOrCreateSessionKey(path string) ([]byte, error) {
	key, err := readPrivate(path, 32)
	if err == nil {
		if len(key) != 32 {
			return nil, errors.New("invalid session key length")
		}
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	key = make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return nil, err
	}
	created, err := createPrivate(path, key)
	if err != nil {
		return nil, err
	}
	if !created {
		return LoadOrCreateSessionKey(path)
	}
	return key, nil
}

// ReadExistingSessionKey never creates or replaces key material.
func ReadExistingSessionKey(path string) ([]byte, error) {
	key, err := readPrivate(path, 32)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("invalid session key length")
	}
	return key, nil
}
