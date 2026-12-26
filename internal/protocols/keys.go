package protocols

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"time"
)

// keypair is native X25519 key generation. For WireGuard-compatible keys the
// raw private scalar uses clamping as wg genkey does; Reality uses the same
// cryptographic scalar in URL-safe unpadded base64.
func keypair(encoding *base64.Encoding) (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	b[0] &= 248
	b[31] &= 127
	b[31] |= 64
	p, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", "", err
	}
	return encoding.EncodeToString(p.Bytes()), encoding.EncodeToString(p.PublicKey().Bytes()), nil
}
func randomKey(encoding *base64.Encoding) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return encoding.EncodeToString(b), nil
}
func randomInt(low, high int) (int, error) {
	if high < low {
		return 0, fmt.Errorf("invalid random range")
	}
	v, e := rand.Int(rand.Reader, big.NewInt(int64(high-low+1)))
	if e != nil {
		return 0, e
	}
	return low + int(v.Int64()), nil
}

// RealityNewState creates a valid Reality state in memory. It never writes
// files, starts a process, or enables the running service.
func RealityNewState(port int, dest string, now time.Time) (Object, error) {
	if !realityDestRE.MatchString(dest) {
		return nil, fmt.Errorf("Маска должна иметь вид host:443, например %s.", RealityDefaultDest)
	}
	if port < 1024 || port > 65535 {
		return nil, fmt.Errorf("Порт Reality должен быть в диапазоне 1024–65535.")
	}
	priv, pub, e := keypair(base64.RawURLEncoding)
	if e != nil {
		return nil, e
	}
	ids := make([]string, 4)
	for i := range ids {
		b := make([]byte, 4)
		if _, e = rand.Read(b); e != nil {
			return nil, e
		}
		ids[i] = hex.EncodeToString(b)
	}
	return RealityValidate(Object{"enabled": true, "port": port, "dest": dest, "private_key": priv, "public_key": pub, "short_ids": ids, "enabled_at": now.Unix()})
}
