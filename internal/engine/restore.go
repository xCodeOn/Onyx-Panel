package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type builtApply struct {
	Plan    protocols.DeploymentPlan
	Configs []host.Config
	Pinned  *PinnedRestorePolicy
}

// RestoreReconcileOptions preserves exact backup-owned bytes after verifying
// semantic equivalence to the trusted native renderer; never execute archive
// configuration on the strength of the archive itself.
type RestoreReconcileOptions struct {
	Preserve map[string][]byte
	Overlay  map[string][]byte
	Pinned   *PinnedRestorePolicy
}

// PinnedRestorePolicy is only a trusted runtime snapshot captured before
// publication, authenticated by the private external restore job hash.
type PinnedRestorePolicy struct {
	BaseSHA  string
	Warp     protocols.Object
	Cascades []protocols.Object
}
type RestorePrepared struct {
	Pinned *PinnedRestorePolicy
	Inputs map[string]string
}

func pinBaseSHA(c protocols.XrayRenderConfig) string {
	b, _ := json.Marshal(struct {
		Warp     protocols.Object
		Cascades []protocols.Object
	}{c.Warp, c.Cascades})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func capturePin(c protocols.XrayRenderConfig, base string) *PinnedRestorePolicy {
	b, _ := json.Marshal(PinnedRestorePolicy{base, c.Warp, c.Cascades})
	var out PinnedRestorePolicy
	_ = json.Unmarshal(b, &out)
	return &out
}

type RestoreArtifact struct {
	Path     string
	Data     []byte
	Mode     uint32
	UID, GID uint32
}
type RestoreRuntimeSnapshot struct {
	Registry                 []byte
	Artifacts                []RestoreArtifact
	ManagedUnits, ManagedAWG []string
	Pinned                   *PinnedRestorePolicy
}

func sameJSONBytes(a, b []byte) bool {
	decode := func(raw []byte) (any, bool) {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		var x any
		if d.Decode(&x) != nil || d.Decode(new(any)) != io.EOF {
			return nil, false
		}
		return x, true
	}
	x, ok := decode(a)
	if !ok {
		return false
	}
	y, ok := decode(b)
	if !ok {
		return false
	}
	xx, _ := json.Marshal(x)
	yy, _ := json.Marshal(y)
	return bytes.Equal(xx, yy)
}
func readRestoreArtifact(root, path string) (RestoreArtifact, error) {
	var out RestoreArtifact
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return out, errors.New("invalid restore artifact")
	}
	p := filepath.Join(root, strings.TrimPrefix(path, "/"))
	fd, e := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return out, e
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > host.MaxConfigBytes || fi.Mode().Perm()&0022 != 0 {
		return out, errors.New("unsafe restore runtime artifact")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return out, errors.New("linked restore runtime artifact")
	}
	b, e := io.ReadAll(io.LimitReader(f, host.MaxConfigBytes+1))
	if e != nil || len(b) > host.MaxConfigBytes {
		return out, errors.New("restore runtime artifact too large")
	}
	out = RestoreArtifact{path, b, uint32(fi.Mode().Perm()), st.Uid, st.Gid}
	return out, nil
}
func (f *FixtureManager) restoreGuard() error {
	if f.config.DeploymentRunner == nil {
		return errors.New("typed restore deployment required")
	}
	if f.root == "/" {
		if _, ok := f.config.Permit.ReceiptIdentity(); !ok {
			return migrate.ErrProductionLocked
		}
	}
	return nil
}
func (f *FixtureManager) restoreLocked(fn func() error) error {
	if e := f.restoreGuard(); e != nil {
		return e
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p := store.Under(f.root)
	return store.WithLock(p.Data+".lock", func() error { return store.WithLock(p.Users+".lock", fn) })
}
func (f *FixtureManager) currentRegistry() (RestoreArtifact, protocols.Object, error) {
	a, e := readRestoreArtifact(f.root, host.Users)
	if e != nil {
		return a, nil, e
	}
	d, e := store.ReadObject(filepath.Join(f.root, strings.TrimPrefix(host.Users, "/")))
	if e != nil {
		return a, nil, e
	}
	for _, field := range []string{"users", "subscriptions"} {
		rows, ok := d[field].([]any)
		if !ok {
			return a, nil, errors.New("invalid restore registry collection")
		}
		for _, row := range rows {
			if store.Object(row) == nil {
				return a, nil, errors.New("malformed registry record")
			}
		}
	}
	for _, u := range maps(d["users"]) {
		switch store.String(u["protocol"]) {
		case "vless", "hysteria", "awg20", "awg31", "tuic", "web", "mtproto":
		default:
			return a, nil, errors.New("unsupported restore profile protocol")
		}
	}
	v, e := json.Marshal(d)
	if e != nil || !sameJSONBytes(a.Data, v) {
		return a, nil, errors.New("registry changed during restore read")
	}
	return a, d, nil
}

// CaptureRestoreRuntime verifies old generated artifacts against the actual
// installed runtime *before* any restore file is changed. Unsupported/manual
// drift blocks restore rather than guessing how to restore a third-party file.
func (f *FixtureManager) CaptureRestoreRuntime(ctx context.Context) (RestoreRuntimeSnapshot, error) {
	var out RestoreRuntimeSnapshot
	e := f.restoreLocked(func() error {
		raw, registry, e := f.currentRegistry()
		if e != nil {
			return e
		}
		out.Registry = raw.Data
		built, e := f.buildApply(ctx, registry, registry, &RestoreReconcileOptions{})
		if e != nil {
			return e
		}
		out.Pinned = built.Pinned
		seen := map[string]bool{}
		add := func(path string, data []byte, exact bool) error {
			if seen[path] {
				return nil
			}
			seen[path] = true
			a, e := readRestoreArtifact(f.root, path)
			if e != nil {
				return e
			}
			same := bytes.Equal(a.Data, data)
			if !exact {
				same = sameJSONBytes(a.Data, data)
			}
			if !same {
				return errors.New("installed runtime differs from trusted native renderer")
			}
			out.Artifacts = append(out.Artifacts, a)
			return nil
		}
		units, awg, e := inspectInventoryFiles(f.root, f.config.Permit)
		if e != nil {
			return e
		}
		out.ManagedUnits = append([]string(nil), units...)
		for p := range awg {
			out.ManagedAWG = append(out.ManagedAWG, p)
		}
		sort.Strings(out.ManagedAWG)
		for _, u := range maps(registry["users"]) {
			proto := store.String(u["protocol"])
			if proto != "awg20" && proto != "awg31" {
				continue
			}
			if enabled, exists := u["enabled"]; exists && !store.Boolean(enabled) {
				continue
			}
			artifacts, e := protocols.RenderAWGArtifacts(u)
			if e != nil {
				return e
			}
			for _, a := range artifacts {
				if e = add(a.Path, []byte(a.Content), true); e != nil {
					return e
				}
			}
		}
		for _, c := range built.Configs {
			if c.Path == host.Users {
				continue
			}
			if e = add(c.Path, c.Data, false); e != nil {
				return e
			}
		}
		for _, step := range built.Plan.Steps {
			if step.Action == protocols.DeployRemove {
				return errors.New("unreconciled old managed runtime artifact")
			}
			if step.Artifact != nil {
				if e = add(step.Artifact.Path, []byte(step.Artifact.Content), true); e != nil {
					return e
				}
			}
		}
		if built.Plan.SyncFirewall {
			a := built.Plan.Firewall.Script
			if e = add(a.Path, []byte(a.Content), true); e != nil {
				return e
			}
		}
		return nil
	})
	return out, e
}

// ReconcileRestore force-renders all supported typed protocols from the exact
// currently installed registry. Preserve maps only immutable files already
// written by the backup transaction; mismatch aborts before runtime mutation.
func (f *FixtureManager) ReconcileRestore(ctx context.Context, previous []byte, preserve map[string][]byte) error {
	return f.ReconcileRestorePinned(ctx, previous, preserve, nil)
}
func (f *FixtureManager) ReconcileRestorePinned(ctx context.Context, previous []byte, preserve map[string][]byte, pinned *PinnedRestorePolicy) error {
	return f.restoreLocked(func() error {
		raw, next, e := f.currentRegistry()
		if e != nil {
			return e
		}
		var prior protocols.Object
		d := json.NewDecoder(bytes.NewReader(previous))
		d.UseNumber()
		if e = d.Decode(&prior); e != nil || prior == nil || d.Decode(new(any)) != io.EOF {
			return errors.New("invalid prior restore registry")
		}
		p := map[string][]byte{}
		for k, v := range preserve {
			p[k] = append([]byte(nil), v...)
		}
		p[host.Users] = raw.Data
		built, e := f.buildApply(ctx, next, prior, &RestoreReconcileOptions{Preserve: p, Pinned: pinned})
		if e != nil {
			return e
		}
		report, e := f.deployment().Apply(ctx, built.Plan, built.Configs)
		if e != nil || !report.Committed && !report.NoOp {
			return errors.New("restore runtime deployment not confirmed")
		}
		return nil
	})
}

// PreflightRestore renders the complete candidate using archive JSON overlays
// in memory before backup publishes any files. No service/config mutation.
func (f *FixtureManager) PreflightRestore(ctx context.Context, previous, registry []byte, overlay, preserve map[string][]byte) (RestorePrepared, error) {
	var prepared RestorePrepared
	e := f.restoreLocked(func() error {
		prior, e := decodeRestoreRegistry(previous)
		if e != nil {
			return e
		}
		next, e := decodeRestoreRegistry(registry)
		if e != nil {
			return e
		}
		p := map[string][]byte{}
		for k, v := range preserve {
			p[k] = append([]byte(nil), v...)
		}
		p[host.Users] = registry
		built, e := f.buildApply(ctx, next, prior, &RestoreReconcileOptions{Preserve: p, Overlay: overlay})
		if e != nil {
			return e
		}
		prepared.Pinned = built.Pinned
		prepared.Inputs = map[string]string{}
		for _, path := range []string{host.PanelData, host.Users, host.Reality, host.Routing, host.Warp, host.Cascades} {
			var b []byte
			if path == host.Users {
				b = registry
			} else if v, ok := overlay[path]; ok {
				b = v
			} else {
				a, e := readRestoreArtifact(f.root, path)
				if os.IsNotExist(e) {
					prepared.Inputs[path] = "absent"
					continue
				}
				if e != nil {
					return e
				}
				b = a.Data
			}
			prepared.Inputs[path] = restoreHash(b)
		}
		return nil
	})
	return prepared, e
}
func decodeRestoreRegistry(raw []byte) (protocols.Object, error) {
	var d protocols.Object
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&d) != nil || d == nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid restore registry")
	}
	for _, field := range []string{"users", "subscriptions"} {
		rows, ok := d[field].([]any)
		if !ok {
			return nil, errors.New("invalid restore registry collection")
		}
		for _, v := range rows {
			if store.Object(v) == nil {
				return nil, errors.New("malformed restore registry record")
			}
		}
	}
	for _, u := range maps(d["users"]) {
		switch store.String(u["protocol"]) {
		case "vless", "hysteria", "awg20", "awg31", "tuic", "web", "mtproto":
		default:
			return nil, errors.New("unsupported restore profile protocol")
		}
	}
	return d, nil
}
func (f *FixtureManager) VerifyRestoreRuntimeSnapshot(s RestoreRuntimeSnapshot) error {
	return f.restoreLocked(func() error {
		raw, _, e := f.currentRegistry()
		if e != nil || !bytes.Equal(raw.Data, s.Registry) {
			return errors.New("old restore registry bytes mismatch")
		}
		units, awg, e := inspectInventoryFiles(f.root, f.config.Permit)
		if e != nil {
			return e
		}
		current := []string{}
		for k := range awg {
			current = append(current, k)
		}
		sort.Strings(current)
		if strings.Join(units, "\x00") != strings.Join(s.ManagedUnits, "\x00") || strings.Join(current, "\x00") != strings.Join(s.ManagedAWG, "\x00") {
			return errors.New("managed runtime rollback inventory mismatch")
		}
		for _, want := range s.Artifacts {
			got, e := readRestoreArtifact(f.root, want.Path)
			if e != nil || !bytes.Equal(got.Data, want.Data) || got.Mode != want.Mode || got.UID != want.UID || got.GID != want.GID {
				return errors.New("old runtime artifact rollback mismatch")
			}
		}
		return nil
	})
}

func restoreHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func (f *FixtureManager) VerifyRestorePreflightInputs(inputs map[string]string, old RestoreRuntimeSnapshot) error {
	return f.restoreLocked(func() error {
		if len(inputs) != 6 {
			return errors.New("incomplete restore preflight receipt")
		}
		for _, path := range []string{host.PanelData, host.Users, host.Reality, host.Routing, host.Warp, host.Cascades} {
			want, ok := inputs[path]
			if !ok {
				return errors.New("restore preflight input absent")
			}
			a, e := readRestoreArtifact(f.root, path)
			if want == "absent" {
				if !os.IsNotExist(e) {
					return errors.New("restore input appeared after preflight")
				}
				continue
			}
			if e != nil || restoreHash(a.Data) != want {
				return errors.New("restore input changed after preflight")
			}
		}
		units, awg, e := inspectInventoryFiles(f.root, f.config.Permit)
		if e != nil {
			return e
		}
		names := []string{}
		for k := range awg {
			names = append(names, k)
		}
		sort.Strings(names)
		if strings.Join(units, "\x00") != strings.Join(old.ManagedUnits, "\x00") || strings.Join(names, "\x00") != strings.Join(old.ManagedAWG, "\x00") {
			return errors.New("managed runtime changed before deferred restore")
		}
		for _, expected := range old.Artifacts {
			actual, e := readRestoreArtifact(f.root, expected.Path)
			if e != nil || actual.Mode != expected.Mode || actual.UID != expected.UID || actual.GID != expected.GID || !bytes.Equal(actual.Data, expected.Data) {
				return errors.New("original derived artifact changed before restore")
			}
		}
		return nil
	})
}
