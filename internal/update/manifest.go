// Package update installs signed, immutable Onyx release trees. Application
// data, VPN configuration and existing installations live outside these trees.
package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
)

const (
	ManifestFormat         = 1
	maxManifestBytes       = 1 << 20
	maxArtifacts           = 4096
	maxArtifactBytes int64 = 512 << 20
	maxReleaseBytes  int64 = 2 << 30
	manifestFile           = ".onyx-manifest.json"
	signatureFile          = ".onyx-manifest.sig"
)

var (
	versionRE = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-.][A-Za-z0-9][A-Za-z0-9.-]*)?$`)
	serviceRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._@-]{0,127}$`)
	partRE    = regexp.MustCompile(`^[a-zA-Z0-9._-][a-zA-Z0-9._@+-]{0,199}$`)
)

type Manifest struct {
	Format   int        `json:"format"`
	Version  string     `json:"version"`
	Sequence uint64     `json:"sequence"`
	Files    []Artifact `json:"files"`
}

// Artifact names a regular file in a complete immutable release tree. Service
// is an optional logical unit, interpreted by a separately allow-listed
// controller; it is never passed to a shell.
type Artifact struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`
	Service string `json:"service,omitempty"`
}

type SignedManifest struct {
	Manifest  []byte
	Signature []byte // detached raw Ed25519 signature
}

func validPath(p string) bool {
	if len(p) == 0 || len(p) > 1024 || path.IsAbs(p) || p != path.Clean(p) || strings.Contains(p, "\\") {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == "." || s == ".." || !partRE.MatchString(s) || s == manifestFile || s == signatureFile {
			return false
		}
	}
	return true
}
func validHash(h string) bool {
	if len(h) != sha256.Size*2 || h != strings.ToLower(h) {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil
}

func (m Manifest) Validate() error {
	if m.Format != ManifestFormat {
		return fmt.Errorf("unsupported manifest format %d", m.Format)
	}
	if !versionRE.MatchString(m.Version) || len(m.Version) > 80 || m.Sequence == 0 {
		return errors.New("invalid release version or sequence")
	}
	if len(m.Files) == 0 || len(m.Files) > maxArtifacts {
		return errors.New("invalid artifact count")
	}
	seen := map[string]bool{}
	var size int64
	for _, a := range m.Files {
		if !validPath(a.Path) || seen[a.Path] {
			return fmt.Errorf("invalid or duplicate artifact path %q", a.Path)
		}
		seen[a.Path] = true
		if !validHash(a.SHA256) || a.Size < 0 || a.Size > maxArtifactBytes || (a.Mode != 0600 && a.Mode != 0644 && a.Mode != 0755) {
			return fmt.Errorf("invalid artifact metadata for %q", a.Path)
		}
		if a.Service != "" && !serviceRE.MatchString(a.Service) {
			return fmt.Errorf("invalid service for %q", a.Path)
		}
		size += a.Size
		if size > maxReleaseBytes {
			return errors.New("release too large")
		}
	}
	for p := range seen {
		for d := path.Dir(p); d != "."; d = path.Dir(d) {
			if seen[d] {
				return fmt.Errorf("file/directory collision: %q", d)
			}
		}
	}
	return nil
}

// decodeStrict rejects duplicate keys, unknown fields and trailing content,
// avoiding divergent interpretations of the same signed JSON.
func decodeStrict(raw []byte, target any) error {
	checker := json.NewDecoder(bytes.NewReader(raw))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 64 {
			return errors.New("JSON nesting exceeds 64 levels")
		}
		token, e := checker.Token()
		if e != nil {
			return e
		}
		d, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			keys := map[string]bool{}
			for checker.More() {
				t, e := checker.Token()
				if e != nil {
					return e
				}
				k, ok := t.(string)
				if !ok {
					return errors.New("invalid JSON key")
				}
				normalized := strings.ToLower(k)
				if keys[normalized] {
					return fmt.Errorf("duplicate JSON key %q", k)
				}
				keys[normalized] = true
				if e := walk(depth + 1); e != nil {
					return e
				}
			}
			_, e = checker.Token()
			return e
		case '[':
			for checker.More() {
				if e := walk(depth + 1); e != nil {
					return e
				}
			}
			_, e = checker.Token()
			return e
		default:
			return errors.New("unexpected JSON delimiter")
		}
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := checker.Token(); err != io.EOF {
		return errors.New("trailing JSON content")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	return nil
}

func (s SignedManifest) Verify(publicKey ed25519.PublicKey) (Manifest, string, error) {
	var m Manifest
	if len(s.Manifest) == 0 || len(s.Manifest) > maxManifestBytes || len(s.Signature) != ed25519.SignatureSize || len(publicKey) != ed25519.PublicKeySize || !ed25519.Verify(publicKey, s.Manifest, s.Signature) {
		return m, "", errors.New("manifest signature verification failed")
	}
	if err := decodeStrict(s.Manifest, &m); err != nil {
		return m, "", fmt.Errorf("decode manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return m, "", err
	}
	sum := sha256.Sum256(s.Manifest)
	return m, hex.EncodeToString(sum[:]), nil
}

// Sign serializes and signs a validated manifest. The signing private key must
// stay offline; it is never included in an install package.
func Sign(m Manifest, key ed25519.PrivateKey) (SignedManifest, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedManifest{}, errors.New("invalid signing key")
	}
	if err := m.Validate(); err != nil {
		return SignedManifest{}, err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return SignedManifest{}, err
	}
	raw = append(raw, '\n')
	if len(raw) > maxManifestBytes {
		return SignedManifest{}, errors.New("manifest too large")
	}
	return SignedManifest{Manifest: raw, Signature: ed25519.Sign(key, raw)}, nil
}
