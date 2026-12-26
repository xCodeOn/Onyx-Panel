package migrate

// Explicit PRIVATE FIXTURE transaction model. No host paths, native process
// execution, systemd calls, or production authority are exposed by this file.
// It exercises old-payload backup, atomic replacement and deterministic
// recovery; a separate authenticated production runner must be qualified
// before replacing any installed relay.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// A fixture runner must prove candidate validation, current process identity
// and actual traffic health externally. It receives no arbitrary command or
// service name. The implementation is injected only by isolated tests.
type relaySwitchFixtureRunner interface {
	ValidateCandidate(context.Context, string, string) error
	StopRelay(context.Context) error
	StartRelay(context.Context) error
	ConfirmRelayHealth(context.Context, string) error
}
type relaySwitchFixture struct {
	root, work string
	runner     relaySwitchFixtureRunner
}
type relaySwitchFixtureFile struct {
	Path, SHA256 string
	Mode         uint32
	UID, GID     int
}
type relaySwitchFixtureJournal struct {
	Format          int
	Phase, Old, New string
	Protected       []relaySwitchFixtureFile
}

const relaySwitchFixtureMarker = ".onyx-web-relay-fixture"
const relaySwitchFixtureMarkerContents = "ONYX_WEB_RELAY_SWITCH_FIXTURE_V1\n"

var fixtureProtectedRelayFiles = []string{
	"etc/tproxy-server/config.json", "etc/tproxy-server/profiles.json",
	"etc/systemd/system/tproxy-server.service", "etc/caddy/Caddyfile", "srv/tproxy-site/index.html",
}

func (s relaySwitchFixture) lock() (func(), error) {
	if s.runner == nil || privateTemp(s.root) != nil || privateTemp(s.work) != nil || contained(s.root, s.work) || contained(s.work, s.root) {
		return nil, errors.New("private disjoint WEB relay fixture roots required")
	}
	b, m, e := read(filepath.Join(s.root, relaySwitchFixtureMarker), 128)
	if e != nil || m != 0600 || string(b) != relaySwitchFixtureMarkerContents {
		return nil, errors.New("WEB relay switch fixture marker required")
	}
	// Serialize panel migrations in the same fixture as well as separate relay jobs.
	unlock, e := acquire(filepath.Join(s.root, ".onyx-panel-migration.lock"))
	if e != nil {
		return nil, e
	}
	w, e := acquire(filepath.Join(s.work, "relay-switch.lock"))
	if e != nil {
		unlock()
		return nil, e
	}
	return func() { w(); unlock() }, nil
}
func (s relaySwitchFixture) path() (string, error) {
	return child(s.root, strings.TrimPrefix(WebRelayInstallPath, "/"))
}
func (s relaySwitchFixture) stage(name string) string { return filepath.Join(s.work, name) }
func (s relaySwitchFixture) save(j relaySwitchFixtureJournal) error {
	b, e := json.Marshal(j)
	if e != nil {
		return e
	}
	return write(s.stage("relay-switch.json"), b, 0600)
}
func (s relaySwitchFixture) load() (relaySwitchFixtureJournal, error) {
	var j relaySwitchFixtureJournal
	b, m, e := read(s.stage("relay-switch.json"), 64<<10)
	if e != nil {
		return j, e
	}
	if m != 0600 || json.Unmarshal(b, &j) != nil {
		return j, errors.New("invalid relay switch journal")
	}
	canonical, e := json.Marshal(j)
	if e != nil || !bytes.Equal(b, canonical) || j.Format != 1 || !relayDigestValid(j.Old) || !relayDigestValid(j.New) || j.Old == j.New || len(j.Protected) != len(fixtureProtectedRelayFiles) {
		return j, errors.New("invalid relay switch journal identity")
	}
	switch j.Phase {
	case "prepared", "switching", "committed", "rolledback":
	default:
		return j, errors.New("invalid relay switch phase")
	}
	for i, v := range j.Protected {
		if v.Path != fixtureProtectedRelayFiles[i] || !relayDigestValid(v.SHA256) || v.Mode > 0777 || v.UID < 0 || v.GID < 0 {
			return j, errors.New("invalid protected relay metadata")
		}
	}
	return j, nil
}
func relayFixtureMetadata(path, rel string) (relaySwitchFixtureFile, error) {
	b, m, e := read(path, maxWebRelaySize)
	if e != nil {
		return relaySwitchFixtureFile{}, e
	}
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != m || fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return relaySwitchFixtureFile{}, errors.New("unsafe relay fixture file")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return relaySwitchFixtureFile{}, errors.New("unsafe relay fixture inode")
	}
	return relaySwitchFixtureFile{rel, hash(b), uint32(m), int(st.Uid), int(st.Gid)}, nil
}
func (s relaySwitchFixture) snapshotProtected() ([]relaySwitchFixtureFile, error) {
	out := make([]relaySwitchFixtureFile, 0, len(fixtureProtectedRelayFiles))
	for _, rel := range fixtureProtectedRelayFiles {
		p, e := child(s.root, rel)
		if e != nil {
			return nil, e
		}
		m, e := relayFixtureMetadata(p, rel)
		if e != nil {
			return nil, e
		}
		out = append(out, m)
	}
	return out, nil
}
func (s relaySwitchFixture) checkProtected(j relaySwitchFixtureJournal) error {
	now, e := s.snapshotProtected()
	if e != nil {
		return e
	}
	if len(now) != len(j.Protected) {
		return errors.New("protected relay data missing")
	}
	for i, v := range now {
		if v != j.Protected[i] {
			return fmt.Errorf("protected file changed: %s", v.Path)
		}
	}
	return nil
}
func (s relaySwitchFixture) readOld(j relaySwitchFixtureJournal) ([]byte, error) {
	b, m, e := read(s.stage("old.bin"), maxWebRelaySize)
	if e != nil || m != 0600 || hash(b) != j.Old {
		return nil, errors.New("old relay backup failed integrity")
	}
	return b, nil
}
func (s relaySwitchFixture) checkExecutable(expected string) error {
	p, e := s.path()
	if e != nil {
		return e
	}
	meta, e := relayFixtureMetadata(p, WebRelayInstallPath)
	if e != nil || meta.Mode != 0755 || meta.UID != os.Geteuid() || meta.GID != os.Getegid() || meta.SHA256 != expected {
		return errors.New("installed fixture relay identity/metadata differs")
	}
	return nil
}
func (s relaySwitchFixture) rollback(j relaySwitchFixtureJournal) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	old, e := s.readOld(j)
	if e != nil {
		return e
	}
	if e = s.checkProtected(j); e != nil {
		return e
	}
	// Unknown contents are never overwritten by a recovery path.
	if s.checkExecutable(j.Old) != nil && s.checkExecutable(j.New) != nil {
		return errors.New("unexpected relay bytes; retain recovery journal")
	}
	if j.Phase == "prepared" {
		if e = s.checkExecutable(j.Old); e != nil {
			return e
		}
	} else {
		if e = s.runner.StopRelay(ctx); e != nil {
			return e
		}
		if s.checkExecutable(j.Old) != nil {
			if e = s.checkExecutable(j.New); e != nil {
				return e
			}
			p, e := s.path()
			if e != nil {
				return e
			}
			if e = write(p, old, 0755); e != nil {
				return e
			}
		}
		if e = s.checkExecutable(j.Old); e != nil {
			return e
		}
		if e = s.runner.StartRelay(ctx); e != nil {
			return e
		}
	}
	if e = s.runner.ConfirmRelayHealth(ctx, j.Old); e != nil {
		return e
	}
	if e = s.checkProtected(j); e != nil {
		return e
	}
	j.Phase = "rolledback"
	return s.save(j)
}

// apply permits opaque synthetic executable bytes for fixture testing. It is
// not the production verifier: actual bundle and independent receipt checks
// are implemented separately; no fixture signature is treated as authority.
func (s relaySwitchFixture) apply(ctx context.Context, oldDigest, newDigest string, candidate []byte) error {
	unlock, e := s.lock()
	if e != nil {
		return e
	}
	defer unlock()
	if !relayDigestValid(oldDigest) || !relayDigestValid(newDigest) || oldDigest == newDigest || len(candidate) == 0 || len(candidate) > maxWebRelaySize || hash(candidate) != newDigest {
		return errors.New("invalid fixture switch identities")
	}
	for _, n := range []string{"relay-switch.json", "old.bin", "new.bin"} {
		if _, e = os.Lstat(s.stage(n)); !errors.Is(e, os.ErrNotExist) {
			return errors.New("existing relay switch journal or staging data; explicit recovery required")
		}
	}
	if e = s.checkExecutable(oldDigest); e != nil {
		return e
	}
	if e = s.runner.ConfirmRelayHealth(ctx, oldDigest); e != nil {
		return e
	}
	p, e := s.path()
	if e != nil {
		return e
	}
	old, m, e := read(p, maxWebRelaySize)
	if e != nil || m != 0755 || hash(old) != oldDigest {
		return errors.New("old relay changed before snapshot")
	}
	protected, e := s.snapshotProtected()
	if e != nil {
		return e
	}
	if e = write(s.stage("old.bin"), old, 0600); e != nil {
		return e
	}
	if e = write(s.stage("new.bin"), candidate, 0755); e != nil {
		return e
	}
	j := relaySwitchFixtureJournal{Format: 1, Phase: "prepared", Old: oldDigest, New: newDigest, Protected: protected}
	if _, e = s.readOld(j); e != nil {
		return e
	}
	staged, mode, e := read(s.stage("new.bin"), maxWebRelaySize)
	if e != nil || mode != 0755 || hash(staged) != newDigest {
		return errors.New("staged candidate integrity failed")
	}
	if e = s.save(j); e != nil {
		return e
	}
	fail := func(cause error) error {
		if rb := s.rollback(j); rb != nil {
			return errors.Join(cause, fmt.Errorf("relay recovery required: %w", rb))
		}
		return cause
	}
	if e = s.runner.ValidateCandidate(ctx, s.stage("new.bin"), newDigest); e != nil {
		return fail(e)
	}
	if e = s.checkProtected(j); e != nil {
		return fail(e)
	}
	if e = s.checkExecutable(oldDigest); e != nil {
		return fail(e)
	}
	// Durable intent precedes all service changes.
	j.Phase = "switching"
	if e = s.save(j); e != nil {
		return e
	}
	if e = s.runner.StopRelay(ctx); e != nil {
		return fail(e)
	}
	if e = s.checkExecutable(oldDigest); e != nil {
		return fail(e)
	}
	if e = write(p, candidate, 0755); e != nil {
		return fail(e)
	}
	if e = s.checkExecutable(newDigest); e != nil {
		return fail(e)
	}
	if e = s.runner.StartRelay(ctx); e != nil {
		return fail(e)
	}
	if e = s.runner.ConfirmRelayHealth(ctx, newDigest); e != nil {
		return fail(e)
	}
	if e = s.checkProtected(j); e != nil {
		return fail(e)
	}
	j.Phase = "committed"
	if e = s.save(j); e != nil {
		j.Phase = "switching"
		return fail(e)
	}
	return nil
}
func (s relaySwitchFixture) recover() error {
	unlock, e := s.lock()
	if e != nil {
		return e
	}
	defer unlock()
	j, e := s.load()
	if e != nil {
		return e
	}
	switch j.Phase {
	case "committed":
		if e = s.checkExecutable(j.New); e != nil {
			return e
		}
		return s.checkProtected(j)
	case "rolledback":
		if e = s.checkExecutable(j.Old); e != nil {
			return e
		}
		return s.checkProtected(j)
	default:
		return s.rollback(j)
	}
}
