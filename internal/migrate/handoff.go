package migrate

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

type HandoffRequest struct {
	Discovery        DiscoveryOptions
	Release          update.SignedManifest
	ReleaseKey       ed25519.PublicKey
	Qualification    *SignedManifest
	QualificationKey ed25519.PublicKey
	OldBackup        string
}
type Handoff struct {
	Mode                    string        `json:"mode"`
	Host                    Discovery     `json:"host"`
	Release                 update.Plan   `json:"release"`
	Backup                  *BackupReport `json:"backup,omitempty"`
	PanelArtifactFound      bool          `json:"panel_artifact_found"`
	QualificationVerified   bool          `json:"qualification_verified"`
	ProductionAllowed       bool          `json:"production_allowed"`
	MissingBaselinePackages []string      `json:"missing_baseline_packages"`
	MissingFreshAssets      []string      `json:"missing_fresh_assets"`
	PreserveComponents      []string      `json:"preserve_components"`
	Steps                   []string      `json:"steps"`
	Blockers                []string      `json:"blockers"`
}

var freshAssets = func() []string {
	a := []string{}
	for _, p := range BootstrapCoreAssets("") {
		a = append(a, p.BundlePath)
	}
	return a
}()

// PlanHandoff uses only read-only platform/legacy discovery and the signed
// updater planner; it downloads, starts, installs and extracts nothing.
func PlanHandoff(ctx context.Context, request HandoffRequest) (Handoff, error) {
	p := Handoff{Steps: []string{}, Blockers: []string{}, MissingBaselinePackages: []string{}, MissingFreshAssets: []string{}, PreserveComponents: []string{}}
	if request.Discovery.Root == "" {
		request.Discovery.Root = "/"
	}
	host, err := Discover(ctx, request.Discovery)
	if err != nil {
		return p, err
	}
	p.Host = host
	manifest, _, err := request.Release.Verify(request.ReleaseKey)
	if err != nil {
		return p, err
	}
	// Designated release tree only; prefix components cannot redirect to a
	// different root via symlink. Nonexistent opt directory is allowed in a
	// fresh plan; no directory creation occurs during planning.
	releaseRoot := filepath.Join(request.Discovery.Root, "opt/onyx-next")
	if opt, err := os.Lstat(filepath.Join(request.Discovery.Root, "opt")); err == nil {
		if !opt.IsDir() || opt.Mode().Perm()&0022 != 0 {
			return p, errors.New("unsafe release parent")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return p, err
	}
	current, err := (update.Engine{Root: releaseRoot, PublicKey: request.ReleaseKey}).Plan(ctx, request.Release)
	if err != nil {
		return p, err
	}
	p.Release = current
	source := SourceFresh
	switch host.Layout.Kind {
	case "fresh":
		p.Mode = "fresh-install"
	case "legacy-3.1.5":
		p.Mode = "migrate-3.1.5"
		source = LegacyVersion
	default:
		p.Mode = "blocked-existing"
	}
	if current.From != "" {
		p.Mode = "update-next"
		source = current.From
		if host.Layout.Kind == "legacy-3.1.5" && host.Layout.StandardExecStart && !host.Layout.NextUnitConfigured {
			p.Mode = "blocked-existing"
			p.Blockers = append(p.Blockers, "signed Go pointer exists but legacy unit is still active; recover migration before updating")
		}
		if !host.Layout.NextUnitConfigured {
			p.Blockers = append(p.Blockers, "active release pointer alone does not prove an installed Go service")
		}
		if host.Layout.Kind == "partial-existing" || host.Layout.Kind == "unsupported-existing" {
			p.Blockers = append(p.Blockers, "existing release and inconsistent legacy markers require manual review")
		}
	}
	paths := map[string]bool{}
	binarySHA := ""
	for _, a := range manifest.Files {
		paths[a.Path] = true
		if a.Path == "bin/onyx-panel" && a.Mode == 0755 && (a.Service == "onyx-panel" || a.Service == "onyx-panel.service") {
			binarySHA = a.SHA256
		}
	}
	p.PanelArtifactFound = binarySHA != ""
	if !p.PanelArtifactFound {
		p.Blockers = append(p.Blockers, "qualified executable bin/onyx-panel is missing from signed release")
	}
	for _, pkg := range host.Packages {
		if !pkg.Installed {
			p.MissingBaselinePackages = append(p.MissingBaselinePackages, pkg.Name)
		}
	}
	if p.Mode == "fresh-install" {
		for _, a := range freshAssets {
			if !paths[a] {
				p.MissingFreshAssets = append(p.MissingFreshAssets, a)
			}
		}
		// Existing Caddy or another component on a nominally fresh system is
		// preserved pending ownership/port validation; never silently replaced.
		p.Steps = append(p.Steps, "verify offline prerequisites and all pinned core assets", "check existing services, ports and domain ownership", "stage fresh data, secure admin credentials and private route", "validate native panel and core configurations", "activate authorized services and verify health; rollback on failure")
		if len(p.MissingFreshAssets) > 0 {
			p.Blockers = append(p.Blockers, "fresh-install release lacks required baseline core assets")
		}
		if len(p.MissingBaselinePackages) > 0 {
			p.Blockers = append(p.Blockers, "baseline prerequisite packages missing; offline package supply not verified")
		}
	} else if p.Mode == "migrate-3.1.5" {
		p.Steps = append(p.Steps, "verify separately preprovisioned exact dashboard font component before stopping Python")
		if request.Discovery.Root == "/" && verifyInstalledDashboardFonts() != nil {
			p.Blockers = append(p.Blockers, "exact separate dashboard font component not preprovisioned")
		}
		p.Steps = append(p.Steps, "verify original panel, private route, domain, clients and backups", "stage signed Go binary and unit preserving prior environment", "quiesce state writers without restarting VPN cores", "take and independently verify private full system snapshot", "switch only panel service; health-check and rollback on failure")
	} else if p.Mode == "update-next" {
		p.Steps = append(p.Steps, "verify signed release and active release manifest", "reuse unchanged artifacts; stage only changed payloads", "validate candidates; switch release pointer atomically", "activate affected services only; health-check and rollback")
	} else {
		p.Blockers = append(p.Blockers, "legacy tree is partial, unsupported, or unsafe; automatic fresh install forbidden")
	}
	for _, c := range host.Components {
		if c.Present {
			p.PreserveComponents = append(p.PreserveComponents, c.Name)
		} else if p.Mode == "migrate-3.1.5" {
			p.Blockers = append(p.Blockers, "legacy core component absent: "+c.Name)
		}
	}
	if request.OldBackup != "" {
		b, e := InspectBackup(request.OldBackup)
		if e != nil {
			return p, e
		}
		p.Backup = &b
		if !b.Compatible {
			p.Blockers = append(p.Blockers, "supplied legacy export lacks matching 3.1.5 registry and panel data")
		}
	}
	if request.Qualification != nil {
		q, e := request.Qualification.Verify(request.QualificationKey)
		if e != nil {
			return p, e
		}
		if q.Source != source || q.Target != manifest.Version || q.BinarySHA256 != binarySHA || q.Scope != ScopeProduction {
			return p, errors.New("production qualification does not match exact source, target and signed panel binary")
		}
		p.QualificationVerified = true
	} else {
		p.Blockers = append(p.Blockers, "independent signed production qualification not supplied")
	}
	p.Blockers = append(p.Blockers, host.Issues...)
	p.Blockers = append(p.Blockers, "production controller and full behavioral parity not qualified in this source preview")
	p.ProductionAllowed = false
	return p, nil
}

// ProductionBackend is the future implementation boundary. Its operations
// must revalidate the signed package against the plan, acquire an exclusive
// install lock and perform the verified transaction, not invoke an arbitrary
// uploaded script. No backend is provided in this preview.
type ProductionBackend interface {
	InstallFresh(context.Context, HandoffRequest, Handoff) error
	MigrateLegacy(context.Context, HandoffRequest, Handoff) error
	UpdateNext(context.Context, HandoffRequest, Handoff) error
}

var ErrProductionLocked = errors.New("production installation remains locked until independent parity and live controller qualification")

// ExecuteProduction always fails before calling a backend in this preview,
// even with a valid signature. It still verifies the actual plan on demand,
// so a future implementation cannot rely on stale or handcrafted reports.
func ExecuteProduction(ctx context.Context, request HandoffRequest, backend ProductionBackend) error {
	p, e := PlanHandoff(ctx, request)
	if e != nil {
		return e
	}
	if !ProductionAllowed() || !p.ProductionAllowed || !p.QualificationVerified || len(p.Blockers) > 0 || p.Host.Fixture || backend == nil {
		return ErrProductionLocked
	}
	switch p.Mode {
	case "fresh-install":
		return backend.InstallFresh(ctx, request, p)
	case "migrate-3.1.5":
		return backend.MigrateLegacy(ctx, request, p)
	case "update-next":
		return backend.UpdateNext(ctx, request, p)
	}
	return ErrProductionLocked
}

// FreshAssetNames identifies baseline bundle inputs; it is not evidence that
// the files exist or that redistribution/implementation has been approved.
func FreshAssetNames() []string { return append([]string(nil), freshAssets...) }
