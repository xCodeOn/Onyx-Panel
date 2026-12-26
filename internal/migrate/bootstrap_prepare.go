package migrate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"unicode"
	"unicode/utf8"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
)

// BootstrapPreparation contains operator-selected identities and independent
// public keys. Generating private settings does not qualify or install a
// release, verify DNS ownership, or authorize any live runtime.
type BootstrapPreparation struct {
	Domain, Email, MTProtoHost, AdminName, TUICCoreSHA256 string
	ReleasePublicKey, QualificationPublicKey              ed25519.PublicKey
}

func PrepareBootstrapInput(p BootstrapPreparation, password string) (BootstrapInput, error) {
	var zero BootstrapInput
	if !utf8.ValidString(password) || len(password) < 12 || len(password) > 128 {
		return zero, errors.New("administrator password must be 12–128 UTF-8 bytes")
	}
	for _, r := range password {
		if unicode.IsControl(r) {
			return zero, errors.New("administrator password contains a control character")
		}
	}
	if p.MTProtoHost == "" {
		p.MTProtoHost = p.Domain
	}
	// Distinct random values, with full validation via the existing planner.
	panel, path, primary, session, bridge := make([]byte, 16), make([]byte, 12), make([]byte, 16), make([]byte, 32), make([]byte, 32)
	for _, b := range [][]byte{panel, path, primary, session, bridge} {
		if _, e := rand.Read(b); e != nil {
			return zero, e
		}
	}
	h, e := auth.HashPassword(password)
	if e != nil {
		return zero, e
	}
	i := BootstrapInput{Domain: p.Domain, Email: p.Email, MTProtoHost: p.MTProtoHost, AdminName: p.AdminName,
		PanelPath: "/panel-" + hex.EncodeToString(panel), XrayPath: "/vless-" + hex.EncodeToString(path),
		PrimarySecret: hex.EncodeToString(primary), SessionKey: session, TUICBridgeKey: bridge, AdminHash: h,
		ReleasePublicKey: append(ed25519.PublicKey(nil), p.ReleasePublicKey...), QualificationPublicKey: append(ed25519.PublicKey(nil), p.QualificationPublicKey...),
		TUICCoreSHA256: p.TUICCoreSHA256, XrayCoreSHA256: XrayVerifiedBaselineBinarySHA256}
	if e = validBootstrap(i); e != nil {
		return zero, e
	}
	if _, e = RenderBootstrap(i); e != nil {
		return zero, e
	}
	return i, nil
}
