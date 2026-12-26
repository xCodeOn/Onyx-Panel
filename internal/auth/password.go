// Package auth implements the administrative authentication contracts of Onyx.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth/internal/scrypt"
)

// Scrypt parameters and storage format match Onyx 3.1.5 exactly.
// 16 random salt bytes, followed by 32 derived bytes, standard Base64.
// Cap the number of memory-hard derivations active concurrently on small VPSes.
var deriveSlots = make(chan struct{}, 2)

func derivePassword(password string, salt []byte) ([]byte, error) {
	deriveSlots <- struct{}{}
	defer func() { <-deriveSlots }()
	return scrypt.Key([]byte(password), salt, 16384, 8, 1, 32)
}

func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	derived, err := derivePassword(password, salt)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(append(salt, derived...)), nil
}

func decodeHash(h string) ([]byte, error) {
	if len(h) != 64 {
		return nil, errors.New("invalid password hash length")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(h)
	if err != nil || len(raw) != 48 {
		return nil, errors.New("invalid password hash")
	}
	return raw, nil
}

func CheckPassword(password, hash string) bool {
	raw, err := decodeHash(hash)
	if err != nil {
		return false
	}
	derived, err := derivePassword(password, raw[:16])
	return err == nil && subtle.ConstantTimeCompare(raw[16:], derived) == 1
}

// Unknown logins still perform one scrypt calculation, making the existence
// of a user less apparent through request timing. This is a fixed dummy salt,
// never an accepted credential.
func dummyCheck(password string) { _, _ = derivePassword(password, make([]byte, 16)) }

// ValidatePasswordHash checks the legacy encoded format without deriving a
// password or accepting any credentials.
func ValidatePasswordHash(hash string) error { _, err := decodeHash(hash); return err }
