package hosthelpers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const certRel = "etc/onyx-panel-xray/tls/domain.crt"
const keyRel = "etc/onyx-panel-xray/tls/domain.key"
const xrayUnit = "onyx-panel-xray.service"
const tuicUnit = "onyx-panel-tuic.service"

var domainRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]$`)

type TLSRuntime interface {
	ProbeLiveCertificate(context.Context, string) ([]byte, error) // leaf DER
	ValidateCaddy(context.Context) error
	ReloadCaddy(context.Context) error
	Wait(context.Context, time.Duration) error
	CoreActive(context.Context, string) (bool, error)
	ValidateCore(context.Context, string) error
	CaptureCounters(context.Context, []string) error
	RestartCore(context.Context, string) error
	HealthCore(context.Context, string) error
}
type TLS struct {
	permit  *migrate.RuntimePermit
	Root    string
	Runtime TLSRuntime
	Now     func() time.Time
}
type TLSReport struct {
	Changed, RolledBack bool
	Restarted           []string
}
type tlsReceipt struct {
	Phase                   string `json:"phase"`
	OldExists               bool   `json:"old_exists"`
	OldCert, OldKey         string
	OldCertMode, OldKeyMode uint32
	NewCert, NewKey         string
	Units, Attempted        []string
}

func sha(b []byte) string       { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func validDigest(v string) bool { b, e := hex.DecodeString(v); return e == nil && len(b) == 32 }
func (t TLS) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}
func (t TLS) domain() (string, error) {
	path, e := rooted(t.Root, "etc/systemd/system/caddy.service.d/tproxy.conf")
	if e != nil {
		return "", e
	}
	b, _, e := readRegular(path, 64<<10, false)
	if e != nil {
		return "", e
	}
	value := ""
	count := 0
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "Environment=TPROXY_HOSTNAME="); ok {
			value = v
			count++
		}
	}
	if count != 1 || !domainRE.MatchString(value) || !strings.Contains(value, ".") || strings.Contains(value, "..") {
		return "", errors.New("invalid or ambiguous Caddy hostname")
	}
	return value, nil
}
func validateLeaf(raw []byte, domain string, now time.Time) (*x509.Certificate, error) {
	cert, e := x509.ParseCertificate(raw)
	if e != nil || cert.VerifyHostname(domain) != nil || now.Before(cert.NotBefore) || !cert.NotAfter.After(now.Add(24*time.Hour)) {
		return nil, errors.New("live TLS certificate invalid or expires too soon")
	}
	return cert, nil
}
func (t TLS) live(ctx context.Context, domain, mode string) (*x509.Certificate, error) {
	now := t.now()
	probe := func() (*x509.Certificate, error) {
		b, e := t.Runtime.ProbeLiveCertificate(ctx, domain)
		if e != nil {
			return nil, e
		}
		return validateLeaf(b, domain, now)
	}
	cert, e := probe()
	if mode == "sync" {
		return cert, e
	}
	need := mode == "--force" || e != nil || cert == nil || !cert.NotAfter.After(now.Add(14*24*time.Hour))
	if !need {
		return cert, nil
	}
	if t.Runtime.ValidateCaddy(ctx) != nil || t.Runtime.ReloadCaddy(ctx) != nil {
		return nil, errors.New("Caddy certificate maintenance validation/reload failed")
	}
	for n := 0; n < 24; n++ {
		cert, e = probe()
		if e == nil {
			return cert, nil
		}
		if e = t.Runtime.Wait(ctx, 5*time.Second); e != nil {
			return nil, e
		}
	}
	return nil, errors.New("Caddy did not supply valid live certificate")
}
func (t TLS) findPair(ctx context.Context, domain string, live *x509.Certificate) ([]byte, []byte, error) {
	// Bounded known Caddy homes only, no /root scan and no arbitrary symlinks.
	roots := []string{"var/lib/caddy/caddy/certificates", "var/lib/caddy/.local/share/caddy/certificates", "etc/caddy"}
	entries := 0
	for _, rel := range roots {
		root, e := rooted(t.Root, rel)
		if e != nil {
			continue
		}
		fi, e := os.Lstat(root)
		if e != nil || !fi.IsDir() {
			continue
		}
		var cert, key []byte
		e = filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			entries++
			if entries > 8192 {
				return errors.New("certificate search exceeds entry limit")
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			local, _ := filepath.Rel(root, p)
			if strings.Count(local, string(os.PathSeparator)) > 12 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() || d.Name() != domain+".crt" || filepath.Base(filepath.Dir(p)) != domain {
				return nil
			}
			c, _, e := readRegular(p, 1<<20, false)
			if e != nil {
				return nil
			}
			k, mode, e := readRegular(strings.TrimSuffix(p, ".crt")+".key", 1<<20, false)
			if e != nil || mode&0007 != 0 {
				return nil
			}
			pair, e := tls.X509KeyPair(c, k)
			if e != nil || len(pair.Certificate) == 0 || !bytes.Equal(pair.Certificate[0], live.Raw) {
				return nil
			}
			cert, key = c, k
			return filepath.SkipAll
		})
		if e != nil {
			return nil, nil, e
		}
		if cert != nil {
			return cert, key, nil
		}
	}
	return nil, nil, errors.New("live Caddy certificate/key pair not found in approved storage")
}
func usesTLS(raw []byte) (bool, error) {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return false, errors.New("invalid core config")
	}
	cert, key := false, false
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, v := range x {
				if s, ok := v.(string); ok {
					if (k == "certificateFile" || k == "certificate_path") && s == "/"+certRel {
						cert = true
					}
					if (k == "keyFile" || k == "key_path") && s == "/"+keyRel {
						key = true
					}
				}
				walk(v)
			}
		case []any:
			for _, a := range x {
				walk(a)
			}
		}
	}
	walk(v)
	if cert != key {
		return false, errors.New("core config uses an incomplete managed TLS pair")
	}
	return cert && key, nil
}
func (t TLS) units(ctx context.Context) ([]string, error) {
	units := []string{}
	for _, c := range []struct{ unit, rel string }{{xrayUnit, "etc/onyx-panel-xray/config.json"}, {tuicUnit, "etc/onyx-panel-tuic/config.json"}} {
		active, e := t.Runtime.CoreActive(ctx, c.unit)
		if e != nil {
			return nil, e
		}
		if !active {
			continue
		}
		p, e := rooted(t.Root, c.rel)
		if e != nil {
			return nil, e
		}
		b, _, e := readRegular(p, 16<<20, false)
		if e != nil {
			return nil, e
		}
		yes, e := usesTLS(b)
		if e != nil {
			return nil, e
		}
		if yes {
			units = append(units, c.unit)
		}
	}
	return units, nil
}
func (t TLS) state() string        { return filepath.Join(t.Root, "var/lib/onyx-panel/tls-helper") }
func (t TLS) path(n string) string { return filepath.Join(t.state(), n) }
func (t TLS) lock() (func(), error) {
	if e := externalHelperRoot(t.Root, t.permit); e != nil {
		return nil, e
	}
	if t.Runtime == nil {
		return nil, errors.New("explicit fixture TLS runtime required")
	}
	p, e := rooted(t.Root, "var/lib/onyx-panel/tls-helper")
	if e != nil {
		return nil, e
	}
	if e = os.Mkdir(p, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return nil, e
	}
	fi, e := os.Lstat(p)
	if e != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return nil, errors.New("invalid TLS journal directory")
	}
	return lockFile(filepath.Join(p, "lock"))
}
func (t TLS) save(j tlsReceipt) error {
	b, e := json.Marshal(j)
	if e != nil {
		return e
	}
	return writeAtomic(t.path("journal"), b, 0600)
}
func (t TLS) clear() error {
	for _, n := range []string{"old.crt", "old.key", "new.crt", "new.key", "journal"} {
		if e := os.Remove(t.path(n)); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	return syncDir(t.state())
}
func (t TLS) load() (tlsReceipt, error) {
	var j tlsReceipt
	b, _, e := readRegular(t.path("journal"), 64<<10, true)
	if e != nil {
		return j, e
	}
	if json.Unmarshal(b, &j) != nil {
		return j, errors.New("invalid TLS journal")
	}
	canonical, e := json.Marshal(j)
	if e != nil || !bytes.Equal(b, canonical) || (j.Phase != "prepared" && j.Phase != "committed" && j.Phase != "rolledback") || !validDigest(j.NewCert) || !validDigest(j.NewKey) || (j.OldExists && (!validDigest(j.OldCert) || !validDigest(j.OldKey))) || j.OldCertMode > 0777 || j.OldKeyMode > 0777 {
		return j, errors.New("invalid TLS receipt")
	}
	seen := map[string]bool{}
	for _, u := range j.Units {
		if (u != xrayUnit && u != tuicUnit) || seen[u] {
			return j, errors.New("invalid TLS unit receipt")
		}
		seen[u] = true
	}
	seenA := map[string]bool{}
	for _, u := range j.Attempted {
		if !seen[u] || seenA[u] {
			return j, errors.New("invalid TLS attempt receipt")
		}
		seenA[u] = true
	}
	return j, nil
}
func (t TLS) rollback(j tlsReceipt) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	paths := []struct {
		rel, stage, oldHash, newHash string
		mode                         uint32
	}{{certRel, "old.crt", j.OldCert, j.NewCert, j.OldCertMode}, {keyRel, "old.key", j.OldKey, j.NewKey, j.OldKeyMode}}
	oldBytes := [][]byte{}
	for _, f := range paths {
		p, e := rooted(t.Root, f.rel)
		if e != nil {
			return e
		}
		live, _, e := readRegular(p, 1<<20, false)
		if e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if e == nil && sha(live) != f.newHash && (!j.OldExists || sha(live) != f.oldHash) {
			return errors.New("external TLS file change conflicts with rollback")
		}
		if j.OldExists {
			b, _, e := readRegular(t.path(f.stage), 1<<20, true)
			if e != nil || sha(b) != f.oldHash {
				return errors.New("TLS rollback snapshot invalid")
			}
			oldBytes = append(oldBytes, b)
		}
	}
	// Before resetting any already attempted core again, preserve its counters.
	if len(j.Attempted) > 0 && t.Runtime.CaptureCounters(ctx, append([]string(nil), j.Attempted...)) != nil {
		return errors.New("TLS rollback counter capture failed")
	}
	for n, f := range paths {
		p, e := rooted(t.Root, f.rel)
		if e != nil {
			return e
		}
		if j.OldExists {
			if e = managedWriter(p, oldBytes[n], os.FileMode(f.mode), "xray", t.permit); e != nil {
				return e
			}
		} else if e = os.Remove(p); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	if e := syncDir(filepath.Join(t.Root, "etc/onyx-panel-xray/tls")); e != nil {
		return e
	}
	for _, u := range j.Attempted {
		if t.Runtime.ValidateCore(ctx, u) != nil || t.Runtime.RestartCore(ctx, u) != nil || t.Runtime.HealthCore(ctx, u) != nil {
			return errors.New("TLS rollback core activation failed")
		}
	}
	j.Phase = "rolledback"
	if e := t.save(j); e != nil {
		return e
	}
	return t.clear()
}
func (t TLS) recoverLocked() error {
	j, e := t.load()
	if errors.Is(e, os.ErrNotExist) {
		return t.clear()
	}
	if e != nil {
		return e
	}
	if j.Phase != "prepared" {
		return t.clear()
	}
	return t.rollback(j)
}
func (t TLS) Recover() error {
	unlock, e := t.lock()
	if e != nil {
		return e
	}
	defer unlock()
	return t.recoverLocked()
}
func (t TLS) Sync(ctx context.Context, mode string) (TLSReport, error) {
	p := TLSReport{Restarted: []string{}}
	if mode != "sync" && mode != "--maintain" && mode != "--force" {
		return p, errors.New("invalid TLS helper mode")
	}
	unlock, e := t.lock()
	if e != nil {
		return p, e
	}
	defer unlock()
	if e = t.recoverLocked(); e != nil {
		return p, e
	}
	domain, e := t.domain()
	if e != nil {
		return p, e
	}
	live, e := t.live(ctx, domain, mode)
	if e != nil {
		return p, e
	}
	cert, key, e := t.findPair(ctx, domain, live)
	if e != nil {
		return p, e
	}
	cp, e := rooted(t.Root, certRel)
	if e != nil {
		return p, e
	}
	kp, e := rooted(t.Root, keyRel)
	if e != nil {
		return p, e
	}
	if _, e = managedGroup(cp, "xray", t.permit); e != nil {
		return p, e
	}
	if _, e = managedGroup(kp, "xray", t.permit); e != nil {
		return p, e
	}
	oldC, cm, ce := readRegular(cp, 1<<20, false)
	oldK, km, ke := readRegular(kp, 1<<20, false)
	exists := ce == nil && ke == nil
	if !exists && !(errors.Is(ce, os.ErrNotExist) && errors.Is(ke, os.ErrNotExist)) {
		return p, errors.New("existing TLS pair incomplete or unsafe")
	}
	same := exists && bytes.Equal(cert, oldC) && bytes.Equal(key, oldK)
	if same && cm == 0640 && km == 0640 {
		return p, nil
	}
	units := []string{}
	if !same {
		units, e = t.units(ctx)
		if e != nil {
			return p, e
		}
	}
	if !exists && len(units) > 0 {
		return p, errors.New("active TLS core has no restorable certificate pair")
	}
	j := tlsReceipt{Phase: "prepared", OldExists: exists, OldCertMode: uint32(cm), OldKeyMode: uint32(km), NewCert: sha(cert), NewKey: sha(key), Units: units}
	if exists {
		j.OldCert = sha(oldC)
		j.OldKey = sha(oldK)
		if e = writeAtomic(t.path("old.crt"), oldC, 0600); e != nil {
			return p, e
		}
		if e = writeAtomic(t.path("old.key"), oldK, 0600); e != nil {
			return p, e
		}
	}
	if e = writeAtomic(t.path("new.crt"), cert, 0600); e != nil {
		return p, e
	}
	if e = writeAtomic(t.path("new.key"), key, 0600); e != nil {
		return p, e
	}
	if e = t.save(j); e != nil {
		return p, e
	}
	fail := func(cause error) (TLSReport, error) {
		if rb := t.rollback(j); rb != nil {
			return p, fmt.Errorf("TLS transaction rollback pending: %w", rb)
		}
		p.RolledBack = true
		return p, cause
	}
	if e = managedWriter(cp, cert, 0640, "xray", t.permit); e != nil {
		return fail(e)
	}
	if e = managedWriter(kp, key, 0640, "xray", t.permit); e != nil {
		return fail(e)
	}
	for _, u := range units {
		if t.Runtime.ValidateCore(ctx, u) != nil {
			return fail(errors.New("TLS candidate core validation failed"))
		}
	}
	if len(units) > 0 && t.Runtime.CaptureCounters(ctx, append([]string(nil), units...)) != nil {
		return fail(errors.New("TLS counter capture failed"))
	}
	for _, u := range units {
		if e = ctx.Err(); e != nil {
			return fail(e)
		}
		j.Attempted = append(j.Attempted, u)
		if e = t.save(j); e != nil {
			return fail(e)
		}
		if t.Runtime.RestartCore(ctx, u) != nil || t.Runtime.HealthCore(ctx, u) != nil {
			return fail(errors.New("TLS core activation failed"))
		}
		p.Restarted = append(p.Restarted, u)
	}
	j.Phase = "committed"
	if e = t.save(j); e != nil {
		j.Phase = "prepared"
		if t.save(j) != nil {
			return p, errors.New("TLS receipt uncertain; preserve private backup")
		}
		return fail(e)
	}
	p.Changed = true
	return p, t.clear()
}
