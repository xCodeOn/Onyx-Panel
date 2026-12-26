package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const fluxCore = "/opt/onyx-panel/openflux/openflux"

type OpenFluxServiceRuntime struct {
	Permit     *migrate.RuntimePermit
	Root       string
	Services   platform.ServiceJobs
	CoreSHA256 string
	CoreDigest func() (string, error)
	Ownership  TrustedFilePolicy
	mu         sync.Mutex
	pending    []fluxServiceRecord
}

var _ FixtureFluxRuntime = (*OpenFluxServiceRuntime)(nil)

type fluxServiceRecord struct {
	ID, Unit                  string
	Before, After             []byte
	BeforeMode, AfterMode     uint32
	BeforeOwner, AfterOwner   *fileOwner
	BeforeExists, AfterExists bool
	Observation               platform.ServiceObservation
}

func fluxUnitText(id string, d store.Document) ([]byte, error) {
	if !openflux.ProfileID(id) || !openflux.Configured(d) {
		return nil, errors.New("invalid OpenFlux service config")
	}
	transport, e := openflux.CleanTransport(store.String(d["transport"]))
	if e != nil {
		return nil, e
	}
	p, e := openflux.ProfilePaths("/", id)
	if e != nil {
		return nil, e
	}
	ios := store.Boolean(d["ios_compatible"])
	if id != "main" {
		plat, e := openflux.CleanPlatform(store.String(d["platform"]))
		if e != nil {
			return nil, e
		}
		ios = plat == "ios"
	}
	encryption := ""
	if !ios {
		encryption = " --encryption-key-file=" + p.Key
	}
	desc := "Onyx Panel OpenFlux exit node"
	if id != "main" {
		desc = "Onyx Panel OpenFlux profile " + id
	}
	// Only fixed path literals and enumerated transport/codec/mode enter this
	// fixed legacy shell template; the document URL remains in a separate file
	// and is passed as one quoted argument, never interpreted as shell source.
	return []byte(fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target
ConditionPathExists=%s

[Service]
Type=simple
User=onyx-openflux
Group=onyx-openflux
UMask=0077
ExecStart=/bin/sh -c 'exec %s --role=exit --mode=l4 --codec=batched --transport=%s --url "$$(cat %s)"%s'
Restart=on-failure
RestartSec=4
TimeoutStopSec=15
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=true
LockPersonality=true
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
`, desc, p.Enabled, fluxCore, transport, p.URL, encryption)), nil
}
func (r *OpenFluxServiceRuntime) verifyCore() error {
	digest := r.CoreSHA256
	if r.CoreDigest != nil {
		var e error
		digest, e = r.CoreDigest()
		if e != nil {
			return errors.New("approved OpenFlux digest unavailable")
		}
	}
	if len(digest) != 64 || strings.ToLower(digest) != digest {
		return errors.New("approved OpenFlux binary digest required")
	}
	if _, e := hex.DecodeString(digest); e != nil {
		return errors.New("invalid OpenFlux binary digest")
	}
	path := filepath.Join(r.Root, strings.TrimPrefix(fluxCore, "/"))
	if e := fixturePath(r.Root, fluxCore); e != nil {
		return e
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return errors.New("OpenFlux binary unavailable")
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	st, e := file.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Mode().Perm()&0111 == 0 || st.Size() > 256<<20 {
		return errors.New("unsafe OpenFlux binary")
	}
	h := sha256.New()
	if _, e = io.Copy(h, io.LimitReader(file, (256<<20)+1)); e != nil || hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("OpenFlux binary digest mismatch")
	}
	return nil
}
func (r *OpenFluxServiceRuntime) readUnit(id string) ([]byte, uint32, bool, *fileOwner, error) {
	p, e := openflux.ProfilePaths(r.Root, id)
	if e != nil {
		return nil, 0, false, nil, e
	}
	return readAppOwned(r.Root, p.Unit, 64<<10, 0022)
}
func fluxChanged(before, next OpenFluxState) ([]string, map[string]store.Document, map[string]store.Document, error) {
	bm, e := fluxMap(before)
	if e != nil {
		return nil, nil, nil, e
	}
	nm, e := fluxMap(next)
	if e != nil {
		return nil, nil, nil, e
	}
	set := map[string]bool{}
	for id := range bm {
		set[id] = true
	}
	for id := range nm {
		set[id] = true
	}
	ids := []string{}
	for id := range set {
		if !jsonEqual(bm[id], nm[id]) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids, bm, nm, nil
}
func (r *OpenFluxServiceRuntime) check() error {
	if e := runtimeControllerRoot(r.Root, r.Permit); e != nil {
		return e
	}
	if r.Services.Root != r.Root || r.Services.Commands == nil {
		return errors.New("isolated OpenFlux service runtime required")
	}
	return nil
}
func (r *OpenFluxServiceRuntime) ValidateOpenFlux(ctx context.Context, before, next OpenFluxState) error {
	if e := r.check(); e != nil {
		return e
	}
	ids, _, nm, e := fluxChanged(before, next)
	if e != nil {
		return e
	}
	// Unknown unit overrides can invalidate the generated security sandbox.
	for _, id := range ids {
		p, _ := openflux.ProfilePaths(r.Root, id)
		dir := p.Unit + ".d"
		rel, e := filepath.Rel(r.Root, dir)
		if e != nil {
			return e
		}
		if e = fixturePath(r.Root, rel); e != nil {
			return e
		}
		if entries, e := os.ReadDir(dir); e == nil && len(entries) > 0 {
			return errors.New("unknown OpenFlux unit drop-ins")
		} else if e != nil && !os.IsNotExist(e) {
			return e
		}
		if nm[id] != nil {
			if e = r.verifyCore(); e != nil {
				return e
			}
			raw, e := fluxUnitText(id, nm[id])
			if e != nil {
				return e
			}
			if e = r.Services.ValidateOpenFluxUnit(ctx, p.Service, raw); e != nil {
				return e
			}
		}
	}
	return nil
}
func (r *OpenFluxServiceRuntime) SnapshotOpenFlux(ctx context.Context, before, next OpenFluxState) ([]byte, error) {
	if e := r.check(); e != nil {
		return nil, e
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending = nil
	ids, _, nm, e := fluxChanged(before, next)
	if e != nil {
		return nil, e
	}
	records := []fluxServiceRecord{}
	for _, id := range ids {
		p, _ := openflux.ProfilePaths(r.Root, id)
		old, mode, exists, owner, e := r.readUnit(id)
		if e != nil {
			return nil, e
		}
		obs, e := r.Services.Inspect(ctx, p.Service)
		if e != nil {
			return nil, e
		}
		if exists && obs.Load != "loaded" || !exists && obs.Load != "not-found" {
			return nil, errors.New("OpenFlux unit inventory mismatch")
		}
		record := fluxServiceRecord{ID: id, Unit: p.Service, Before: old, BeforeMode: mode, BeforeExists: exists, BeforeOwner: owner, Observation: obs}
		if d := nm[id]; d != nil {
			record.After, e = fluxUnitText(id, d)
			if e != nil {
				return nil, e
			}
			record.AfterExists = true
		} else if id == "main" && exists {
			record.After = old
			record.AfterExists = true
		}
		rel, _ := filepath.Rel(r.Root, p.Unit)
		record.AfterMode, record.AfterOwner, e = r.Ownership.selectFile("/"+rel, mode, 0644, owner, record.AfterExists, 0022)
		if e != nil {
			return nil, e
		}
		records = append(records, record)
	}
	raw, e := json.Marshal(records)
	if e != nil || len(raw) > 1<<20 {
		return nil, errors.New("OpenFlux unit snapshot too large")
	}
	r.pending = records
	return raw, nil
}
func (r *OpenFluxServiceRuntime) matches(rec fluxServiceRecord, before bool) bool {
	raw, m, exists, o, e := r.readUnit(rec.ID)
	if e != nil {
		return false
	}
	if before {
		return exists == rec.BeforeExists && (!exists || m == rec.BeforeMode && sameFileOwner(o, rec.BeforeOwner) && string(raw) == string(rec.Before))
	}
	return exists == rec.AfterExists && (!exists || m == rec.AfterMode && sameFileOwner(o, rec.AfterOwner) && string(raw) == string(rec.After))
}
func (r *OpenFluxServiceRuntime) ApplyOpenFluxRuntime(ctx context.Context, before, next OpenFluxState) error {
	if e := r.check(); e != nil {
		return e
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ids, _, nm, e := fluxChanged(before, next)
	if e != nil || len(r.pending) != len(ids) {
		return errors.New("OpenFlux runtime snapshot unavailable")
	}
	for i, rec := range r.pending {
		if rec.ID != ids[i] || !r.matches(rec, true) {
			return errors.New("OpenFlux unit changed during transaction")
		}
	}
	// Stop removed profiles before deleting their unit files. Existing active
	// profiles with a new config are restarted only after validated units publish.
	for _, rec := range r.pending {
		p, _ := openflux.ProfilePaths(r.Root, rec.ID)
		if nm[rec.ID] == nil && rec.BeforeExists {
			if e = r.Services.SetEnabled(ctx, rec.Unit, false); e != nil {
				return e
			}
			if rec.ID != "main" {
				if e = fluxWriteOwned(r.Root, p.Unit, nil, 0, false, nil); e != nil {
					return e
				}
			}
			continue
		}
		if rec.AfterExists {
			if e = fluxWriteOwned(r.Root, p.Unit, rec.After, rec.AfterMode, true, rec.AfterOwner); e != nil {
				return e
			}
		}
	}
	if e = r.Services.DaemonReload(ctx); e != nil {
		return e
	}
	for _, rec := range r.pending {
		d := nm[rec.ID]
		if d == nil {
			got, e := r.Services.Inspect(ctx, rec.Unit)
			if e != nil || got.Active != "inactive" || rec.ID != "main" && got.Load != "not-found" {
				return errors.New("OpenFlux removal not verified")
			}
			continue
		}
		if !openflux.Enabled(d) {
			if e = r.Services.Stop(ctx, rec.Unit); e != nil {
				return e
			}
			continue
		}
		if e = r.verifyCore(); e != nil {
			return e
		}
		if e = r.Services.SetEnabled(ctx, rec.Unit, true); e != nil {
			return e
		}
		if e = r.Services.RestartVerified(ctx, rec.Unit); e != nil {
			return e
		}
		if e = r.Services.Stable(ctx, rec.Unit); e != nil {
			return e
		}
	}
	for _, rec := range r.pending {
		if !r.matches(rec, false) {
			return errors.New("activated OpenFlux unit metadata conflict")
		}
	}
	r.pending = nil
	return nil
}
func (r *OpenFluxServiceRuntime) RestoreOpenFluxRuntime(ctx context.Context, raw []byte, before, next OpenFluxState) error {
	if e := r.check(); e != nil {
		return e
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ids, _, nm, e := fluxChanged(before, next)
	if e != nil {
		return e
	}
	var records []fluxServiceRecord
	if len(raw) > 1<<20 || json.Unmarshal(raw, &records) != nil || len(records) != len(ids) {
		return errors.New("invalid OpenFlux runtime snapshot")
	}
	for i, rec := range records {
		p, _ := openflux.ProfilePaths(r.Root, ids[i])
		if rec.ID != ids[i] || rec.Unit != p.Service || rec.Observation.Unit != rec.Unit || !validMetadataPair(rec.BeforeOwner, rec.AfterOwner, rec.BeforeExists, rec.AfterExists, rec.BeforeMode, rec.AfterMode, 0022) || len(rec.Before) > 64<<10 || len(rec.After) > 64<<10 {
			return errors.New("invalid OpenFlux unit record")
		}
		if d := nm[rec.ID]; d != nil {
			want, e := fluxUnitText(rec.ID, d)
			if e != nil || !rec.AfterExists || string(want) != string(rec.After) {
				return errors.New("invalid OpenFlux unit candidate")
			}
		}
		if !r.matches(rec, true) && !r.matches(rec, false) {
			return errors.New("OpenFlux unit rollback conflict")
		}
	}
	// Remove newly created unit only after disabling it; existing originals
	// restore exact bytes/mode and controller has already restored profile files.
	for _, rec := range records {
		p, _ := openflux.ProfilePaths(r.Root, rec.ID)
		if !rec.BeforeExists {
			if got, e := r.Services.Inspect(ctx, rec.Unit); e != nil {
				return e
			} else if got.Load == "loaded" {
				if e = r.Services.SetEnabled(ctx, rec.Unit, false); e != nil {
					return e
				}
			}
			if e = fluxWriteOwned(r.Root, p.Unit, nil, 0, false, nil); e != nil {
				return e
			}
		} else {
			if e = fluxWriteOwned(r.Root, p.Unit, rec.Before, rec.BeforeMode, true, rec.BeforeOwner); e != nil {
				return e
			}
		}
	}
	if e = r.Services.DaemonReload(ctx); e != nil {
		return e
	}
	for _, rec := range records {
		if rec.Observation.Active == "active" {
			if e = r.verifyCore(); e != nil {
				return e
			}
		}
		if e = r.Services.Restore(ctx, rec.Observation); e != nil {
			return e
		}
		if rec.Observation.Active == "active" {
			if e = r.Services.Stable(ctx, rec.Unit); e != nil {
				return e
			}
		}
	}
	r.pending = nil
	return nil
}

// ActiveOpenFlux reports only observed systemd active state for a validated
// profile identity. An unavailable or ambiguous unit returns an error.
func (r *OpenFluxServiceRuntime) ActiveOpenFlux(ctx context.Context, id string) (bool, error) {
	if e := r.check(); e != nil {
		return false, e
	}
	p, e := openflux.ProfilePaths(r.Root, id)
	if e != nil {
		return false, e
	}
	state, e := r.Services.Inspect(ctx, p.Service)
	if e != nil {
		return false, e
	}
	return state.Load == "loaded" && state.Active == "active", nil
}
