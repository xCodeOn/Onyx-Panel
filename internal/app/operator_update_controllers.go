package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

// OperatorLocalUpdateSource never downloads or authorizes a package itself.
// A separate root-local preparation binds exact signed candidate and current
// installed source to this one host before its appearance in the UI.
type OperatorLocalUpdateSource struct {
	scheduler                    *ExternalUpdateScheduler
	ReleaseKey, QualificationKey ed25519.PublicKey
	Current                      update.ReleaseIdentity
}

func (s OperatorLocalUpdateSource) List(ctx context.Context) ([]NativeRelease, error) {
	q := s.scheduler
	if q == nil || q.Permit == nil || !q.Permit.OperatorInstalledRuntime() || s.Current.ManifestID == "" || len(s.ReleaseKey) != 32 || len(s.QualificationKey) != 32 || bytes.Equal(s.ReleaseKey, s.QualificationKey) {
		return nil, errors.New("operator update catalog unavailable")
	}
	if e := q.checkRoot(); e != nil {
		return nil, e
	}
	base := q.path(migrate.UpdatePackagesPath)
	if e := qualifiedPackageDirectory(q, base, true); e != nil {
		return nil, e
	}
	entries, e := os.ReadDir(base)
	if e != nil {
		return nil, e
	}
	if len(entries) > 512 {
		return nil, errors.New("too many local operator package entries")
	}
	out := []NativeRelease{}
	seen := map[uint64]string{}
	for _, ent := range entries {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		if !ent.IsDir() || !qualifiedPackageDir.MatchString(ent.Name()) || strings.Contains(ent.Name(), "..") {
			return nil, errors.New("unsafe operator package entry")
		}
		dir := filepath.Join(base, ent.Name())
		if e = qualifiedPackageDirectory(q, dir, true); e != nil {
			return nil, e
		}
		b, e := q.read(filepath.Join(dir, "manifest.json"), 1<<20, false)
		if e != nil {
			continue
		}
		sig, e := q.read(filepath.Join(dir, "manifest.sig"), 64, false)
		if e != nil {
			continue
		}
		signed := update.SignedManifest{Manifest: b, Signature: sig}
		m, id, e := signed.Verify(s.ReleaseKey)
		if e != nil || m.Sequence <= s.Current.Sequence {
			continue
		}
		if _, e = qualifiedPanelArtifact(m); e != nil {
			continue
		}
		if _, e = migrate.VerifyLocalOperatorUpdateAcceptance(q.Root, signed, s.ReleaseKey, s.QualificationKey, s.Current, time.Now()); e != nil {
			continue
		}
		if prior, ok := seen[m.Sequence]; ok {
			if prior != id {
				return nil, errors.New("conflicting operator update sequence")
			}
			continue
		}
		seen[m.Sequence] = id
		files := filepath.Join(dir, "files")
		if e = qualifiedPackageDirectory(q, files, false); e != nil {
			return nil, e
		}
		out = append(out, NativeRelease{Signed: signed, ArtifactsDir: files})
		if len(out) > 32 {
			return nil, errors.New("too many accepted operator updates")
		}
	}
	return out, nil
}

// Expose the ordinary signed update UI only for exact locally accepted
// targets. Independent component replacement and restore remain locked.
func PrepareOperatorUpdateControllers(ctx context.Context, i QualifiedUpdateControllerInput) (*QualifiedUpdateControllers, error) {
	if i.Permit == nil || !i.Permit.OperatorInstalledRuntime() || os.Geteuid() != 0 || i.Services.Root != "/" || i.Services.Commands == nil || !healDomain.MatchString(i.Domain) || !panelPathPattern.MatchString(i.Prefix) {
		return nil, errors.New("operator update factory input rejected")
	}
	sched := &ExternalUpdateScheduler{Root: "/", Commands: i.Services.Commands, Permit: i.Permit}
	releaseKey, e := sched.read(migrate.ReleasePublicKeyPath, ed25519.PublicKeySize, false)
	if e != nil || len(releaseKey) != ed25519.PublicKeySize {
		return nil, errors.New("operator release trust unavailable")
	}
	qualificationKey, e := sched.read(migrate.QualificationKeyPath, ed25519.PublicKeySize, false)
	if e != nil || len(qualificationKey) != ed25519.PublicKeySize || bytes.Equal(releaseKey, qualificationKey) {
		return nil, errors.New("distinct qualification trust unavailable")
	}
	id, e := readQualifiedIdentity(ctx, sched, ed25519.PublicKey(releaseKey))
	if e != nil || !i.Permit.AllowsLive(id.Version, id.BinarySHA256) {
		return nil, errors.New("installed operator runtime identity unavailable")
	}
	current := update.ReleaseIdentity{Version: id.Version, Sequence: id.Sequence, ManifestID: id.ID}
	out := &QualifiedUpdateControllers{Identity: id}
	out.Updates = &NativeUpdateCoordinator{Engine: update.Engine{Root: qualifiedReleaseTree, PublicKey: ed25519.PublicKey(releaseKey)}, Source: OperatorLocalUpdateSource{scheduler: sched, ReleaseKey: ed25519.PublicKey(releaseKey), QualificationKey: ed25519.PublicKey(qualificationKey), Current: current}, Scheduler: sched, StatusPath: qualifiedUpdateStatus, JobPath: migrate.NativeUpdateJobPath, CurrentVersion: id.Version}
	// Operator UI bridge progress survives the old panel stopping. Manual
	// SSH migrations have no bridge receipt and continue as before.
	out.Updates.LegacyMigrationStatus = func() (store.Document, error) {
		return operatorBridgeMigrationStatus(func(path string, max int64, private bool) ([]byte, error) {
			return operatorBridgeStatusRead(sched, path, max, private)
		}, id)
	}
	return out, nil
}
