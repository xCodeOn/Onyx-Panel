package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

type DiscoveryOptions struct {
	Root string
	// Overrides are accepted only in private fixture roots; real root probes
	// always use runtime.GOARCH and current effective UID.
	Architecture string
	FixtureUID   *int
}
type Package struct {
	Name      string `json:"name"`
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
}
type Component struct {
	Name            string `json:"name"`
	Path            string `json:"path"`
	Present         bool   `json:"present"`
	Executable      bool   `json:"executable"`
	Version         string `json:"version,omitempty"`
	VersionSource   string `json:"version_source,omitempty"`
	BaselineVersion string `json:"baseline_version,omitempty"`
}
type Layout struct {
	Kind                  string               `json:"kind"`
	Legacy                *update.LegacyReport `json:"legacy,omitempty"`
	DomainConfigured      bool                 `json:"domain_configured"`
	PanelPathConfigured   bool                 `json:"panel_path_configured"`
	MTProtoHostConfigured bool                 `json:"mtproto_host_configured"`
	CaddyDropInPresent    bool                 `json:"caddy_dropin_present"`
	CustomPanelDropIns    bool                 `json:"custom_panel_dropins"`
	UnsafeEnvironment     bool                 `json:"unsafe_environment"`
	StandardExecStart     bool                 `json:"stock_panel_exec_start"`
	NextUnitConfigured    bool                 `json:"next_release_exec_start"`
}
type Discovery struct {
	ReadOnly              bool        `json:"read_only"`
	Fixture               bool        `json:"fixture"`
	OS                    string      `json:"os,omitempty"`
	OSVersion             string      `json:"os_version,omitempty"`
	Architecture          string      `json:"architecture"`
	SupportedOS           bool        `json:"supported_os"`
	SupportedArchitecture bool        `json:"supported_architecture"`
	Privileged            bool        `json:"privileged"`
	SystemdMarker         bool        `json:"systemd_runtime_marker"`
	SystemctlPresent      bool        `json:"systemctl_present"`
	DpkgDatabase          bool        `json:"dpkg_database_read"`
	Packages              []Package   `json:"baseline_packages"`
	Components            []Component `json:"components"`
	Layout                Layout      `json:"layout"`
	Issues                []string    `json:"issues"`
	ProductionAllowed     bool        `json:"production_allowed"`
}

var baselinePackages = []string{"bash", "tar", "dpkg", "systemd", "ca-certificates", "curl", "git", "openssl", "dnsutils", "nftables", "util-linux", "python3", "iproute2", "qrencode", "unzip", "xz-utils", "unbound", "unbound-anchor"}

func BaselinePackages() []string {
	p := append([]string(nil), baselinePackages...)
	sort.Strings(p)
	return p
}

var osVersionRE = regexp.MustCompile(`^[0-9]{1,4}(?:\.[0-9]{1,4}){0,3}$`)
var safeVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~:-]{0,80}$`)
var safeDomain = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)
var privatePath = regexp.MustCompile(`^/[a-z0-9][a-z0-9-]{2,58}[a-z0-9]$`)
var coreVersionRE = regexp.MustCompile(`^(?:v?[0-9]+(?:\.[0-9]+){1,3}(?:-[a-zA-Z0-9.-]{1,30})?|nightly-[0-9]{8}-[a-f0-9]{7,16})$`)
var commitRE = regexp.MustCompile(`^[a-f0-9]{7,64}$`)

func rooted(root, rel string) (string, error) {
	if filepath.IsAbs(rel) || filepath.Clean(rel) != rel || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", errors.New("invalid discovery path")
	}
	dir := root
	for _, part := range strings.Split(filepath.Dir(rel), "/") {
		if part == "." {
			continue
		}
		dir = filepath.Join(dir, part)
		fi, e := os.Lstat(dir)
		if e != nil {
			return "", e
		}
		if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return "", errors.New("unsafe discovery directory")
		}
	}
	return filepath.Join(root, rel), nil
}
func readRoot(root, rel string, max int) ([]byte, error) {
	p, e := rooted(root, rel)
	if e != nil {
		return nil, e
	}
	b, _, e := read(p, max)
	return b, e
}
func osRelease(root string) ([]byte, error) {
	p, e := rooted(root, "etc/os-release")
	if e == nil {
		fi, e := os.Lstat(p)
		if e == nil && fi.Mode()&os.ModeSymlink != 0 {
			target, e := os.Readlink(p)
			if e != nil {
				return nil, e
			}
			if target != "../usr/lib/os-release" && target != "/usr/lib/os-release" {
				return nil, errors.New("unexpected os-release symlink")
			}
			return readRoot(root, "usr/lib/os-release", 64<<10)
		}
		if e == nil {
			return readRoot(root, "etc/os-release", 64<<10)
		}
		if !errors.Is(e, os.ErrNotExist) {
			return nil, e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	return readRoot(root, "usr/lib/os-release", 64<<10)
}
func parseOS(b []byte) (string, string, bool) {
	values := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || (k != "ID" && k != "VERSION_ID") {
			continue
		}
		if _, ok = values[k]; ok {
			return "", "", false
		}
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		values[k] = v
	}
	id, v := values["ID"], values["VERSION_ID"]
	if id != "ubuntu" && id != "debian" {
		if regexp.MustCompile(`^[a-z0-9_-]{1,30}$`).MatchString(id) {
			return id, "", false
		}
		return "", "", false
	}
	if !osVersionRE.MatchString(v) {
		return id, "", false
	}
	parts := strings.Split(v, ".")
	major, _ := strconv.Atoi(parts[0])
	minor := 0
	if len(parts) > 1 {
		minor, _ = strconv.Atoi(parts[1])
	}
	supported := id == "ubuntu" && (major > 22 || major == 22 && minor >= 4) || id == "debian" && major >= 12
	return id, v, supported
}
func packageList(b []byte) []Package {
	lookup := map[string]Package{}
	wanted := map[string]bool{}
	for _, p := range baselinePackages {
		wanted[p] = true
	}
	for _, paragraph := range strings.Split(string(b), "\n\n") {
		fields := map[string]string{}
		duplicate := false
		for _, l := range strings.Split(paragraph, "\n") {
			k, v, ok := strings.Cut(l, ": ")
			if !ok || (k != "Package" && k != "Status" && k != "Version") {
				continue
			}
			if _, ok = fields[k]; ok {
				duplicate = true
			}
			fields[k] = v
		}
		name := fields["Package"]
		if duplicate || !wanted[name] || fields["Status"] != "install ok installed" {
			continue
		}
		v := fields["Version"]
		if !safeVersion.MatchString(v) {
			v = ""
		}
		lookup[name] = Package{Name: name, Installed: true, Version: v}
	}
	out := []Package{}
	for _, p := range BaselinePackages() {
		v, ok := lookup[p]
		if !ok {
			v = Package{Name: p}
		}
		out = append(out, v)
	}
	return out
}
func marker(root, rel string) string {
	b, e := readRoot(root, rel, 256)
	if e != nil {
		return ""
	}
	v := strings.TrimSpace(string(b))
	if !safeVersion.MatchString(v) {
		return ""
	}
	return v
}
func fileInfo(root, rel string) (present, executable bool) {
	p, e := rooted(root, rel)
	if e != nil {
		return false, false
	}
	fi, e := os.Lstat(p)
	if e != nil {
		return false, false
	}
	return fi.Mode().IsRegular() && fi.Size() > 0, fi.Mode().IsRegular() && fi.Size() > 0 && fi.Mode().Perm()&0111 != 0
}
func dirPresent(root, rel string) bool {
	p, e := rooted(root, rel)
	if e != nil {
		return false
	}
	fi, e := os.Lstat(p)
	return e == nil && fi.IsDir()
}
func existsAny(root, rel string) bool {
	// An unsafe symlink in an installation marker means partial state, not fresh.
	p, e := rooted(root, rel)
	if e != nil {
		return !errors.Is(e, os.ErrNotExist)
	}
	_, e = os.Lstat(p)
	return !errors.Is(e, os.ErrNotExist)
}
func getComponents(root string) []Component {
	specs := []struct{ name, rel, mark, baseline string }{
		{"Caddy", "usr/local/bin/caddy", "", "2.11.4"},
		{"Relay", "usr/local/bin/tproxy-server", "", "52a5feb7fac38f68da5afef9cedd9b3bfc8473ca"},
		{"MTProto", "opt/MTProxy/objs/bin/mtproto-proxy", "opt/MTProxy/.tproxy-commit", "f36d8af769ffaeac36978d38c2c0f6d1104c2137"},
		{"Xray", "opt/onyx-panel/xray/xray", "opt/onyx-panel/xray/version", "26.7.28"},
		{"OpenFlux", "opt/onyx-panel/openflux/openflux", "opt/onyx-panel/openflux/version", "1.0.0"},
		{"AmneziaWG", "usr/local/bin/amneziawg-go", "", "v3.1.30260828"},
		{"AWG tools", "usr/local/bin/awg", "", "v3.1.30260812"},
		{"AWG quick", "usr/local/bin/awg-quick", "", "v3.1.30260812"},
	}
	status := map[string]json.RawMessage{}
	if b, e := readRoot(root, "var/lib/onyx-panel-components/status.json", 1<<20); e == nil {
		var state struct{ Installed map[string]json.RawMessage }
		if json.Unmarshal(b, &state) == nil {
			status = state.Installed
		}
	}
	out := []Component{}
	for _, s := range specs {
		p, x := fileInfo(root, s.rel)
		rel := s.rel
		if s.name == "Caddy" && !p {
			if pp, xx := fileInfo(root, "usr/bin/caddy"); pp {
				p, x, rel = pp, xx, "usr/bin/caddy"
			}
		}
		c := Component{Name: s.name, Path: "/" + rel, Present: p, Executable: x, BaselineVersion: s.baseline}
		if p && s.mark != "" {
			v := marker(root, s.mark)
			if s.name == "MTProto" {
				if !commitRE.MatchString(v) {
					v = ""
				}
			} else if !coreVersionRE.MatchString(v) {
				v = ""
			}
			if v != "" {
				c.Version = v
				c.VersionSource = "recorded-marker"
			}
		}
		if p && s.name == "AmneziaWG" {
			var v string
			if json.Unmarshal(status["awg"], &v) == nil && coreVersionRE.MatchString(v) {
				c.Version = v
				c.VersionSource = "manager-status"
			}
		}
		out = append(out, c)
	}
	return out
}
func inspectLayout(root string) Layout {
	l := Layout{Kind: "fresh"}
	markers := []string{"etc/onyx-panel/version", "etc/systemd/system/onyx-panel.service", "var/lib/onyx-panel/data.json", "etc/onyx-panel/users.json", "opt/onyx-panel", "etc/tproxy-server/config.json", "opt/MTProxy/.tproxy-commit"}
	for _, p := range markers {
		if existsAny(root, p) {
			l.Kind = "partial-existing"
			break
		}
	}
	if l.Kind == "fresh" {
		return l
	}
	old, e := update.InspectLegacy(root)
	if e == nil {
		l.Legacy = &old
		if old.Version == LegacyVersion && old.FilesPresent == old.FilesRequired && len(old.Issues) == 0 {
			l.Kind = "legacy-3.1.5"
		} else if old.Installed && old.Version != LegacyVersion {
			l.Kind = "unsupported-existing"
		}
	}
	raw, e := readRoot(root, unitRel, maxUnit)
	if e == nil {
		_, unitErr := renderUnit(raw, root)
		l.StandardExecStart = unitErr == nil
		for _, line := range strings.Split(string(raw), "\n") {
			if line == releaseExecStart {
				l.NextUnitConfigured = true
			}
		}
		values := map[string]string{}
		expected := map[string]bool{"ONYX_DOMAIN": true, "ONYX_PANEL_PATH": true, "ONYX_MTPROTO_HOST": true}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "EnvironmentFile=") || strings.HasPrefix(strings.TrimSpace(line), "PassEnvironment=") || strings.HasPrefix(strings.TrimSpace(line), "UnsetEnvironment=") {
				l.UnsafeEnvironment = true
			}
			v, ok := strings.CutPrefix(strings.TrimSpace(line), "Environment=")
			if !ok {
				continue
			}
			k, value, ok := strings.Cut(v, "=")
			if !ok {
				l.UnsafeEnvironment = true
				continue
			}
			if !expected[k] {
				l.UnsafeEnvironment = true
				continue
			}
			if _, duplicate := values[k]; duplicate {
				l.UnsafeEnvironment = true
			}
			values[k] = value
		}
		domain := values["ONYX_DOMAIN"]
		route := values["ONYX_PANEL_PATH"]
		mt := values["ONYX_MTPROTO_HOST"]
		validDomain := func(v string) bool {
			return safeDomain.MatchString(v) && strings.Contains(v, ".") && !strings.Contains(v, "..")
		}
		l.DomainConfigured = validDomain(domain)
		l.PanelPathConfigured = privatePath.MatchString(route)
		addr, e := netip.ParseAddr(mt)
		l.MTProtoHostConfigured = validDomain(mt) || e == nil && addr.Is4()
		if !l.DomainConfigured || !l.PanelPathConfigured || !l.MTProtoHostConfigured {
			l.UnsafeEnvironment = true
		}
	}
	l.CaddyDropInPresent = existsAny(root, "etc/systemd/system/caddy.service.d/tproxy.conf")
	if p, e := rooted(root, "etc/systemd/system/onyx-panel.service.d"); e == nil {
		fi, e := os.Lstat(p)
		if e == nil {
			if !fi.IsDir() {
				l.CustomPanelDropIns = true
			} else if children, e := os.ReadDir(p); e != nil || len(children) > 0 {
				l.CustomPanelDropIns = true
			}
		}
	}
	return l
}

// Discover performs no subprocess execution, network access, package installs,
// environment sourcing or filesystem writes. In /, it permits only explicit
// read-only probes. Other prefixes must be private temporary fixtures.
func Discover(ctx context.Context, o DiscoveryOptions) (Discovery, error) {
	r := Discovery{ReadOnly: true, Issues: []string{}, Packages: []Package{}, Components: []Component{}}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	if o.Root == "" {
		o.Root = "/"
	}
	if o.Root != "/" {
		if e := privateTemp(o.Root); e != nil {
			return r, e
		}
		r.Fixture = true
	} else if o.Architecture != "" || o.FixtureUID != nil {
		return r, errors.New("real-host platform overrides prohibited")
	}
	arch := runtime.GOARCH
	if r.Fixture && o.Architecture != "" {
		arch = o.Architecture
	}
	switch arch {
	case "amd64", "x86_64":
		r.Architecture = "x86_64"
	case "arm64", "aarch64":
		r.Architecture = "aarch64"
	default:
		r.Architecture = "unsupported"
	}
	r.SupportedArchitecture = r.Architecture == "x86_64"
	uid := os.Geteuid()
	if r.Fixture && o.FixtureUID != nil {
		uid = *o.FixtureUID
	}
	r.Privileged = uid == 0
	if b, e := osRelease(o.Root); e == nil {
		r.OS, r.OSVersion, r.SupportedOS = parseOS(b)
	}
	if !r.SupportedOS {
		r.Issues = append(r.Issues, "Ubuntu 22.04+ or Debian 12+ required")
	}
	if !r.SupportedArchitecture {
		r.Issues = append(r.Issues, "baseline core assets require x86_64")
	}
	if !r.Privileged {
		r.Issues = append(r.Issues, "actual install requires root; read-only preflight does not")
	}
	r.SystemdMarker = dirPresent(o.Root, "run/systemd/system")
	_, r.SystemctlPresent = fileInfo(o.Root, "usr/bin/systemctl")
	if !r.SystemdMarker || !r.SystemctlPresent {
		r.Issues = append(r.Issues, "systemd runtime could not be established from fixed-path markers")
	}
	if b, e := readRoot(o.Root, "var/lib/dpkg/status", 32<<20); e == nil {
		r.DpkgDatabase = true
		r.Packages = packageList(b)
	} else {
		r.Packages = packageList(nil)
		r.Issues = append(r.Issues, "dpkg package database not readable")
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	r.Components = getComponents(o.Root)
	r.Layout = inspectLayout(o.Root)
	if r.Layout.Kind == "partial-existing" || r.Layout.Kind == "unsupported-existing" {
		r.Issues = append(r.Issues, "existing legacy tree needs manual qualification; not a fresh system")
	}
	if r.Layout.Kind == "legacy-3.1.5" && (r.Layout.UnsafeEnvironment || r.Layout.CustomPanelDropIns || (!r.Layout.StandardExecStart && !r.Layout.NextUnitConfigured)) {
		r.Issues = append(r.Issues, "legacy service environment or drop-ins need manual qualification")
	}
	if r.Layout.Kind == "legacy-3.1.5" && !r.Layout.CaddyDropInPresent {
		r.Issues = append(r.Issues, "legacy Caddy domain drop-in not found")
	}
	if r.Layout.Kind == "legacy-3.1.5" && r.Layout.Legacy != nil && !r.Layout.Legacy.BackupsPresent {
		r.Issues = append(r.Issues, "no old backup directory observed; require independently verified backup")
	}
	r.ProductionAllowed = false
	return r, nil
}

type BackupReport struct {
	Compatible         bool   `json:"compatible"`
	SourceVersion      string `json:"source_version,omitempty"`
	Files              int    `json:"files"`
	ContainsRegistry   bool   `json:"contains_registry"`
	ContainsPanelData  bool   `json:"contains_panel_data"`
	DomainRecorded     bool   `json:"domain_recorded"`
	FullSystemSnapshot bool   `json:"full_system_snapshot"`
}

// InspectBackup validates an explicitly provided old Onyx archive using the
// native bounded parser; no extraction and no client/domain/key disclosure.
func InspectBackup(path string) (BackupReport, error) {
	var r BackupReport
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return r, errors.New("absolute backup file required")
	}
	parent, e := filepath.EvalSymlinks(filepath.Dir(path))
	if e != nil || parent != filepath.Dir(path) {
		return r, errors.New("unsafe backup parent")
	}
	b, _, e := read(path, backup.MaxArchive)
	if e != nil {
		return r, errors.New("backup is inaccessible or unsafe")
	}
	a, e := backup.Parse(b)
	if e != nil {
		return r, errors.New("backup format or integrity validation failed")
	}
	r.Files = len(a.Files)
	r.ContainsPanelData = a.Files["panel/data.json"] != nil
	r.ContainsRegistry = a.Files["onyx-panel/users.json"] != nil
	if v, ok := a.Manifest["version"].(string); ok && versionPattern.MatchString(v) {
		r.SourceVersion = v
	}
	if v, ok := a.Manifest["domain"].(string); ok && safeDomain.MatchString(v) {
		r.DomainRecorded = true
	}
	r.Compatible = r.ContainsPanelData && r.ContainsRegistry && r.SourceVersion == LegacyVersion
	return r, nil
}
