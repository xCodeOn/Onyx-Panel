package workers

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/notify"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type CertificateExpiry interface {
	Expiry(context.Context, string) (time.Time, error)
}
type PEMCertificateSource struct{ Path string }

// ParseLeafExpiry parses only certificate metadata. The first PEM certificate
// must be the configured domain's leaf; never parse or report private keys.
// Expired certificates are valid inputs for an expiry alert.
func ParseLeafExpiry(raw []byte, domain string) (time.Time, error) {
	if len(raw) == 0 || len(raw) > 1<<20 || domain == "" || strings.ContainsAny(domain, "/\\:@?#\r\n\x00") {
		return time.Time{}, errors.New("invalid certificate metadata")
	}
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 {
		return time.Time{}, errors.New("certificate PEM missing")
	}
	cert, e := x509.ParseCertificate(b.Bytes)
	if e != nil || cert.IsCA || cert.VerifyHostname(domain) != nil || cert.NotAfter.IsZero() {
		return time.Time{}, errors.New("certificate leaf does not match domain")
	}
	return cert.NotAfter, nil
}
func (p PEMCertificateSource) Expiry(ctx context.Context, domain string) (time.Time, error) {
	if ctx.Err() != nil {
		return time.Time{}, ctx.Err()
	}
	if !filepath.IsAbs(p.Path) || filepath.Clean(p.Path) != p.Path {
		return time.Time{}, errors.New("certificate path invalid")
	}
	fd, e := syscall.Open(p.Path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return time.Time{}, errors.New("certificate unavailable")
	}
	f := os.NewFile(uintptr(fd), "certificate")
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 || st.Mode().Perm()&0022 != 0 {
		return time.Time{}, errors.New("unsafe certificate file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil {
		return time.Time{}, errors.New("certificate read failed")
	}
	return ParseLeafExpiry(raw, domain)
}

type CertWatch struct {
	DataPath, Domain string
	Source           CertificateExpiry
	Bell             Bell
	Telegram         *notify.Client
}

func (w CertWatch) Task(ctx context.Context, now time.Time) error {
	if w.Domain == "" || w.Source == nil || w.DataPath == "" || (w.Bell == nil && w.Telegram == nil) {
		return errors.New("certificate watch unavailable")
	}
	day := now.Format("2006-01-02")
	state, e := store.ReadOrEmpty(w.DataPath)
	if e != nil {
		return e
	}
	if store.String(store.Object(state["cert_mark"])["day"]) == day {
		return nil
	}
	exp, e := w.Source.Expiry(ctx, w.Domain)
	if e != nil {
		return errors.New("certificate expiry unavailable")
	}
	// floor rather than Go integer truncation, matching Python timedelta.days
	left := exp.Sub(now)
	days := int64(left / (24 * time.Hour))
	if left < 0 && left%(24*time.Hour) != 0 {
		days--
	}
	if days > 14 {
		return store.UpdateObject(w.DataPath, func(d store.Document) error { delete(d, "cert_mark"); return nil })
	}
	claimed := false
	e = store.UpdateObject(w.DataPath, func(d store.Document) error {
		if store.String(store.Object(d["cert_mark"])["day"]) == day {
			return nil
		}
		d["cert_mark"] = store.Document{"day": day, "days": days}
		claimed = true
		return nil
	})
	if e != nil || !claimed {
		return e
	}
	// Persist the day claim before emission (legacy once/day semantics even if
	// delivery fails). No certificate or credential bytes are ever emitted.
	var errs []error
	if w.Bell != nil {
		if e = w.Bell(ctx, "alert", "cert:"+day, "cert"); e != nil {
			errs = append(errs, errors.New("certificate bell failed"))
		}
	}
	if w.Telegram != nil {
		state, e = store.ReadOrEmpty(w.DataPath)
		if e != nil {
			errs = append(errs, e)
		} else {
			msg := fmt.Sprintf("🔒 Сертификат %s истекает через %d дн.", w.Domain, max(days, 0))
			if _, e = w.Telegram.Notify(ctx, notify.Normalize(store.Object(state["telegram"])), "alerts", msg, now); e != nil {
				errs = append(errs, errors.New("certificate notification failed"))
			}
		}
	}
	return errors.Join(errs...)
}
