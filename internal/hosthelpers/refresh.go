package hosthelpers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const TelegramRoutingURL = "https://core.telegram.org/getProxyConfig"
const routingRel = "etc/mtproxy/proxy-multi.conf"
const maxRouting = 4 << 20

type RefreshRuntime interface {
	FetchPublic(context.Context, string, int) ([]byte, error)
	PrimaryActive(context.Context) (bool, error)
	CapturePrimaryCounters(context.Context) error
	RestartPrimary(context.Context) error
	HealthPrimary(context.Context) error
}
type Refresh struct {
	permit  *migrate.RuntimePermit
	Root    string
	Runtime RefreshRuntime
}
type RefreshReport struct{ Changed, Restarted, RolledBack bool }
type refreshReceipt struct {
	Phase, OldHash, NewHash string
	OldExists, Attempted    bool
	OldMode                 uint32
}

func validRouting(b []byte) bool {
	if len(b) < 100 || len(b) > maxRouting || bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	d, p := false, false
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "default ") {
			d = true
		}
		if strings.HasPrefix(l, "proxy_for ") {
			p = true
		}
		// The original helper requires these two directives and a minimum size.
		// Never interpret downloaded bytes as shell or executable code.
		if strings.IndexFunc(l, func(r rune) bool { return r < 32 && r != '\t' && r != '\r' || r == 127 }) >= 0 {
			return false
		}
	}
	return d && p
}
func (r Refresh) state() string {
	return filepath.Join(r.Root, "var/lib/onyx-panel/mtproxy-refresh-helper")
}
func (r Refresh) path(n string) string { return filepath.Join(r.state(), n) }
func (r Refresh) lock() (func(), error) {
	if e := externalHelperRoot(r.Root, r.permit); e != nil {
		return nil, e
	}
	if r.Runtime == nil {
		return nil, errors.New("explicit fixture refresh runtime required")
	}
	p, e := rooted(r.Root, "var/lib/onyx-panel/mtproxy-refresh-helper")
	if e != nil {
		return nil, e
	}
	if e = os.Mkdir(p, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return nil, e
	}
	fi, e := os.Lstat(p)
	if e != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return nil, errors.New("invalid refresh journal directory")
	}
	return lockFile(filepath.Join(p, "lock"))
}
func (r Refresh) save(j refreshReceipt) error {
	b, e := json.Marshal(j)
	if e != nil {
		return e
	}
	return writeAtomic(r.path("journal"), b, 0600)
}
func (r Refresh) clear() error {
	for _, n := range []string{"old", "journal"} {
		if e := os.Remove(r.path(n)); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	return syncDir(r.state())
}
func (r Refresh) load() (refreshReceipt, error) {
	var j refreshReceipt
	b, _, e := readRegular(r.path("journal"), 64<<10, true)
	if e != nil {
		return j, e
	}
	if json.Unmarshal(b, &j) != nil {
		return j, errors.New("invalid refresh journal")
	}
	b2, e := json.Marshal(j)
	if e != nil || !bytes.Equal(b, b2) || (j.Phase != "prepared" && j.Phase != "committed" && j.Phase != "rolledback") || !validDigest(j.NewHash) || (j.OldExists && !validDigest(j.OldHash)) || j.OldMode > 0777 || (j.Attempted && !j.OldExists) {
		return j, errors.New("invalid refresh receipt")
	}
	return j, nil
}
func (r Refresh) rollback(j refreshReceipt) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p, e := rooted(r.Root, routingRel)
	if e != nil {
		return e
	}
	live, _, e := readRegular(p, maxRouting, false)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e == nil && sha(live) != j.NewHash && (!j.OldExists || sha(live) != j.OldHash) {
		return errors.New("external MTProto config edit conflicts with rollback")
	}
	if j.Attempted && r.Runtime.CapturePrimaryCounters(ctx) != nil {
		return errors.New("refresh rollback counter capture failed")
	}
	if j.OldExists {
		old, _, e := readRegular(r.path("old"), maxRouting, true)
		if e != nil || sha(old) != j.OldHash {
			return errors.New("MTProto rollback snapshot invalid")
		}
		if e = managedWriter(p, old, os.FileMode(j.OldMode), "mtproxy", r.permit); e != nil {
			return e
		}
	} else {
		if e = os.Remove(p); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
		if e = syncDir(filepath.Dir(p)); e != nil {
			return e
		}
	}
	if j.Attempted && (r.Runtime.RestartPrimary(ctx) != nil || r.Runtime.HealthPrimary(ctx) != nil) {
		return errors.New("MTProto rollback health failed")
	}
	j.Phase = "rolledback"
	if e = r.save(j); e != nil {
		return e
	}
	return r.clear()
}
func (r Refresh) recoverLocked() error {
	j, e := r.load()
	if errors.Is(e, os.ErrNotExist) {
		return r.clear()
	}
	if e != nil {
		return e
	}
	if j.Phase != "prepared" {
		return r.clear()
	}
	return r.rollback(j)
}
func (r Refresh) Recover() error {
	unlock, e := r.lock()
	if e != nil {
		return e
	}
	defer unlock()
	return r.recoverLocked()
}
func (r Refresh) Run(ctx context.Context) (RefreshReport, error) {
	p := RefreshReport{}
	unlock, e := r.lock()
	if e != nil {
		return p, e
	}
	defer unlock()
	if e = r.recoverLocked(); e != nil {
		return p, e
	}
	// Explicit runtime adapter owns authorized HTTPS egress. This helper never
	// accepts another host/URL and never itself opens an HTTP connection.
	next, e := r.Runtime.FetchPublic(ctx, TelegramRoutingURL, maxRouting)
	if e != nil || !validRouting(next) {
		return p, errors.New("invalid or unavailable official MTProto routing config")
	}
	dest, e := rooted(r.Root, routingRel)
	if e != nil {
		return p, e
	}
	if _, e = managedGroup(dest, "mtproxy", r.permit); e != nil {
		return p, e
	}
	old, mode, e := readRegular(dest, maxRouting, false)
	exists := e == nil
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return p, e
	}
	same := exists && bytes.Equal(old, next)
	if same && mode == 0640 {
		return p, nil
	}
	active, e := r.Runtime.PrimaryActive(ctx)
	if e != nil {
		return p, e
	}
	restart := active && !same
	if restart && !exists {
		return p, errors.New("active MTProto lacks restorable routing config")
	}
	j := refreshReceipt{Phase: "prepared", OldExists: exists, OldMode: uint32(mode), NewHash: sha(next)}
	if exists {
		j.OldHash = sha(old)
		if e = writeAtomic(r.path("old"), old, 0600); e != nil {
			return p, e
		}
	}
	if e = r.save(j); e != nil {
		return p, e
	}
	fail := func(cause error) (RefreshReport, error) {
		if rb := r.rollback(j); rb != nil {
			return p, fmt.Errorf("refresh rollback pending: %w", rb)
		}
		p.RolledBack = true
		return p, cause
	}
	if restart && r.Runtime.CapturePrimaryCounters(ctx) != nil {
		return fail(errors.New("MTProto counter capture failed"))
	}
	if e = managedWriter(dest, next, 0640, "mtproxy", r.permit); e != nil {
		return fail(e)
	}
	if restart {
		j.Attempted = true
		if e = r.save(j); e != nil {
			return fail(e)
		}
		if r.Runtime.RestartPrimary(ctx) != nil || r.Runtime.HealthPrimary(ctx) != nil {
			return fail(errors.New("MTProto routing activation failed"))
		}
		p.Restarted = true
	}
	j.Phase = "committed"
	if e = r.save(j); e != nil {
		j.Phase = "prepared"
		if r.save(j) != nil {
			return p, errors.New("refresh receipt uncertain; preserve snapshot")
		}
		return fail(e)
	}
	p.Changed = true
	return p, r.clear()
}
