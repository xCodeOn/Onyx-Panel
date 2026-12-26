package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // RFC 6238 compatibility with existing authenticator secrets.
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	TOTPPeriod    = 30 * time.Second
	TOTPDigits    = 6
	MaxTOTPWindow = 10
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func GenerateTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return totpEncoding.EncodeToString(b), nil
}
func decodeTOTP(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.Join(strings.Fields(secret), ""))
	s = strings.TrimRight(s, "=")
	if len(s) == 0 || len(s) > 2048 {
		return nil, errors.New("invalid TOTP secret")
	}
	raw, err := totpEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 {
		return nil, errors.New("invalid TOTP secret")
	}
	return raw, nil
}
func TOTPAt(secret string, now time.Time) (string, error) {
	key, err := decodeTOTP(secret)
	if err != nil {
		return "", err
	}
	if now.Unix() < 0 {
		return "", errors.New("invalid TOTP timestamp")
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/30))
	m := hmac.New(sha1.New, key)
	_, _ = m.Write(counter[:])
	digest := m.Sum(nil)
	off := int(digest[len(digest)-1] & 15)
	value := (binary.BigEndian.Uint32(digest[off:off+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", value), nil
}
func validOTP(code string) bool {
	if len(code) != TOTPDigits {
		return false
	}
	for _, b := range []byte(code) {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}

// VerifyTOTPCounter returns the freshest matching interval for replay-safe
// logins. A missing match, bad secret or invalid time is never accepted.
func VerifyTOTPCounter(secret, code string, now time.Time, window int) (int64, bool) {
	code = strings.TrimSpace(code)
	if !validOTP(code) || window < 0 || window > MaxTOTPWindow {
		return 0, false
	}
	// Check all candidates even after a match. Keep newest if two happen to match.
	var counter int64
	found := false
	for shift := window; shift >= -window; shift-- {
		when := now.Add(time.Duration(shift) * TOTPPeriod)
		expected, err := TOTPAt(secret, when)
		if err == nil && hmac.Equal([]byte(code), []byte(expected)) && !found {
			counter = when.Unix() / 30
			found = true
		}
	}
	return counter, found
}
func VerifyTOTP(secret, code string, now time.Time, window int) bool {
	_, ok := VerifyTOTPCounter(secret, code, now, window)
	return ok
}

// ProvisioningURI returns the legacy-compatible URI field ordering and escaping.
// Default issuer if omitted by caller is "Onyx Panel".
func ProvisioningURI(secret, account, issuer string) string {
	if issuer == "" {
		issuer = "Onyx Panel"
	}
	quote := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	// Python quote keeps slashes by default; preserve this in the URI path.
	issuerPath := strings.ReplaceAll(quote(issuer), "%2F", "/")
	accountPath := strings.ReplaceAll(quote(account), "%2F", "/")
	return "otpauth://totp/" + issuerPath + ":" + accountPath +
		"?secret=" + url.QueryEscape(secret) + "&issuer=" + url.QueryEscape(issuer) +
		"&algorithm=SHA1&digits=" + strconv.Itoa(TOTPDigits) + "&period=30"
}
