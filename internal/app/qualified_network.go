package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/diagnostics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const QualifiedProbeDirectory = "/var/lib/onyx-panel/probes"

// QualifiedNetworkProviderInput comes exclusively from verified installer
// metadata, never request JSON or process environment. The caller supplies
// typed core ownership/Adblock dependencies via platform.QualifiedCoreInput.
type QualifiedNetworkProviderInput struct {
	Core                                      platform.QualifiedCoreInput
	Base                                      Config
	XraySHA256, MTProtoHost, ProbeDir         string
	Resolver                                  nodes.Resolver
	AllowWARPRegistration, AllowExternalProbe bool
}
type QualifiedNetworkProviders struct {
	Core         *platform.QualifiedCore
	Base         Config
	NetworkProbe NetworkProber
	NodeClient   *nodes.Client
}

func qualificationAvailable(p *migrate.RuntimePermit) error {
	if _, ok := p.ReceiptIdentity(); !ok || !migrate.ProductionAllowed() {
		return migrate.ErrProductionLocked
	}
	return nil
}

// Only ordinary panel operations may use the explicit operator trial
// authority. Receipt-based production update/restore entrypoints keep their
// own strict gate; the trial never constructs a production qualification.
func runtimeAuthorityAvailable(p *migrate.RuntimePermit) error {
	if _, ok := p.AuthorityIdentity(); !ok || !migrate.LiveExecutionAllowed() || (p.OperatorTrial() && !p.OperatorInstalledRuntime()) {
		return migrate.ErrProductionLocked
	}
	return nil
}
func validCoreDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && strings.ToLower(s) == s
}
func validateQualifiedNetworkMetadata(i QualifiedNetworkProviderInput) error {
	if i.Base.Root != "" && i.Base.Root != "/" || i.Base.Domain == "" || i.Base.Lifetime == nil {
		return errors.New("trusted live application metadata required")
	}
	if _, e := diagnostics.NewHTTPSProbe(i.Base.Domain, i.Base.Prefix); e != nil {
		return e
	}
	if !panelPathPattern.MatchString(i.Base.Prefix) || i.Base.Prefix == "/onyx-sub" || i.Base.Prefix == "/onyx-invite" || i.Base.Prefix == "/wpp-sub" {
		return errors.New("invalid live panel prefix")
	}
	if i.ProbeDir != QualifiedProbeDirectory {
		return errors.New("unexpected private probe directory")
	}
	if !validCoreDigest(i.XraySHA256) || !validCoreDigest(i.Core.TUICCoreSHA256) {
		return errors.New("verified core digests required")
	}
	if _, e := protocols.ValidateXrayPath(i.Core.XrayPath); e != nil {
		return e
	}
	if e := protocols.VerifyTUICStatsBuild(i.Core.TUICVersion); e != nil {
		return e
	}
	if i.Core.Certificate != "/etc/onyx-panel-xray/tls/domain.crt" || i.Core.CertificateKey != "/etc/onyx-panel-xray/tls/domain.key" {
		return errors.New("unexpected certificate paths")
	}
	if i.MTProtoHost != "" {
		if net.ParseIP(i.MTProtoHost) == nil && (!networkHostRE.MatchString(i.MTProtoHost) || len(i.MTProtoHost) > 253) {
			return errors.New("invalid configured MTProto host")
		}
	}
	return nil
}

// PrepareQualifiedNetworkProviders binds the native core, links, protocol
// checker, network policy/prober and diagnostics. The present hard release
// gate rejects before even validating paths or touching any host resource.
func PrepareQualifiedNetworkProviders(ctx context.Context, i QualifiedNetworkProviderInput) (*QualifiedNetworkProviders, error) {
	if e := runtimeAuthorityAvailable(i.Core.Permit); e != nil {
		return nil, e
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if e := validateQualifiedNetworkMetadata(i); e != nil {
		return nil, e
	}
	if os.Geteuid() != 0 {
		return nil, errors.New("qualified runtime requires administrator service identity")
	}
	if e := trustedProbeDir(i.ProbeDir); e != nil {
		return nil, e
	}
	// Check both exact root-owned identities before building any provider.
	for _, b := range []struct {
		path, digest string
		limit        int64
	}{{platform.Xray, i.XraySHA256, 128 << 20}, {platform.SingBox, i.Core.TUICCoreSHA256, 256 << 20}} {
		f, e := openQualifiedCore(b.path, b.digest, b.limit)
		if e != nil {
			return nil, e
		}
		f.Close()
	}
	resolveDigest := func() (string, error) { return ReadQualifiedXrayDigest(i.Core.Permit, i.XraySHA256) }
	i.Core.XrayDigest = resolveDigest
	prober := qualifiedNetworkProbe{Permit: i.Core.Permit, Native: NativeNetworkProber{Resolver: i.Resolver, OwnDomain: i.Base.Domain, AllowWARPRegistration: i.AllowWARPRegistration, AllowExternalProbe: i.AllowExternalProbe, Now: i.Base.Clock, Tunnel: NativeXrayTunnel{Binary: platform.Xray, SHA256: i.XraySHA256, TempRoot: i.ProbeDir, Resolver: i.Resolver, Permit: i.Core.Permit, XrayDigest: resolveDigest}}}
	i.Core.PinRuntime = func(ctx context.Context, c protocols.XrayRenderConfig, list []protocols.Object) (protocols.XrayRenderConfig, error) {
		s := NetworkState{Routing: c.Routing, Reality: c.Reality, Warp: c.Warp, Bypass: c.Bypass, Cascades: c.Cascades, Users: list, Unbound: c.Unbound}
		pinned, e := prober.PinNetworkRuntime(ctx, s)
		if e != nil {
			return c, e
		}
		c.Warp = pinned.Warp
		c.Cascades = pinned.Cascades
		return c, nil
	}
	if i.Core.XrayCoreSHA256 != "" && i.Core.XrayCoreSHA256 != i.XraySHA256 {
		return nil, errors.New("qualified Xray digest mismatch")
	}
	i.Core.XrayCoreSHA256 = i.XraySHA256
	core, e := platform.PrepareQualifiedCore(i.Core)
	if e != nil {
		return nil, e
	}
	// The installer receipt includes exact version/build tags; confirm the
	// actually installed sing-box, not just the supplied version string.
	result, e := core.Executor.Run(ctx, platform.Command{Executable: platform.SingBox, Args: []string{"version"}})
	if e != nil || result.Code != 0 || strings.TrimSpace(result.Stdout) != strings.TrimSpace(i.Core.TUICVersion) || protocols.VerifyTUICStatsBuild(result.Stdout) != nil {
		return nil, errors.New("qualified TUIC core identity/version mismatch")
	}

	base := i.Base
	base.Root = "/"
	base.Paths = store.Under("/")
	base.Links = NativeLinks{Paths: base.Paths, Domain: base.Domain, MTProtoHost: i.MTProtoHost, Clock: base.Clock}
	base.ClientCheck = func(ctx context.Context, link string) (ClientCheckResult, error) {
		if e := runtimeAuthorityAvailable(i.Core.Permit); e != nil {
			return ClientCheckResult{}, e
		}
		digest, e := resolveDigest()
		if e != nil {
			return ClientCheckResult{}, errors.New("qualified Xray digest refresh unavailable")
		}
		verified, e := openQualifiedCore(platform.Xray, digest, 128<<20)
		if e != nil {
			return ClientCheckResult{}, e
		}
		verified.Close()
		checker, e := platform.NewRuntimeVLESSChecker(i.Base.Domain, platform.Xray, digest, i.ProbeDir, true)
		if e != nil {
			return ClientCheckResult{}, e
		}
		result, e := checker.Check(ctx, link)
		if e != nil {
			return ClientCheckResult{}, e
		}
		return ClientCheckResult{IP: result.IP, Delay: result.Delay, Speed: result.Speed}, nil
	}
	runner := qualifiedDiagnosticsRunner{permit: i.Core.Permit, xrayDigest: i.XraySHA256, refreshDigest: resolveDigest}
	netcheck := qualifiedDiagnosticNetwork{permit: i.Core.Permit, domain: base.Domain, prefix: base.Prefix, probe: NativeNetworkProber{Resolver: i.Resolver}}
	base.Diagnostics = diagnostics.NewManager(diagnostics.CheckService{Runner: runner, Network: netcheck, Now: base.Clock, Snapshot: func(ctx context.Context) (diagnostics.Snapshot, error) {
		return qualifiedDiagnosticSnapshot(ctx, i.Core.Permit, base.Paths)
	}})
	base.Logs = diagnostics.NewLogService(runner)
	return &QualifiedNetworkProviders{Core: core, Base: base, NetworkProbe: prober, NodeClient: nodes.NewClient(nil, i.Resolver)}, nil
}

type qualifiedNetworkProbe struct {
	Permit *migrate.RuntimePermit
	Native NativeNetworkProber
}

func (p qualifiedNetworkProbe) ProbeNetwork(ctx context.Context, r NetworkProbe) (store.Document, error) {
	if e := runtimeAuthorityAvailable(p.Permit); e != nil {
		return nil, e
	}
	return p.Native.ProbeNetwork(ctx, r)
}
func (p qualifiedNetworkProbe) PinNetworkRuntime(ctx context.Context, s NetworkState) (NetworkState, error) {
	if e := runtimeAuthorityAvailable(p.Permit); e != nil {
		return NetworkState{}, e
	}
	return p.Native.PinNetworkRuntime(ctx, s)
}

var _ NetworkProber = qualifiedNetworkProbe{}
var _ NetworkRuntimePinner = qualifiedNetworkProbe{}

func trustedRootParents(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("invalid trusted path")
	}
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path {
		return errors.New("unsafe trusted path")
	}
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return errors.New("unsafe trusted path parent")
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || sys.Uid != 0 {
			return errors.New("untrusted path parent")
		}
		if p == "/" {
			break
		}
	}
	return nil
}
func trustedProbeDir(path string) error {
	if path != QualifiedProbeDirectory {
		return errors.New("unexpected probe directory")
	}
	if e := trustedRootParents(path); e != nil {
		return e
	}
	st, e := os.Lstat(path)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return errors.New("installer-created private probe directory required")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != 0 {
		return errors.New("untrusted probe directory ownership")
	}
	return nil
}
func openQualifiedCore(path, digest string, max int64) (*os.File, error) {
	if path != platform.Xray && path != platform.SingBox && path != fluxCore || !validCoreDigest(digest) {
		return nil, errors.New("unexpected core path or digest")
	}
	if e := trustedRootParents(path); e != nil {
		return nil, e
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, errors.New("qualified core unavailable")
	}
	f := os.NewFile(uintptr(fd), path)
	fail := func() (*os.File, error) { f.Close(); return nil, errors.New("qualified core verification failed") }
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0100 == 0 || st.Mode().Perm()&0022 != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Size() < 100000 || st.Size() > max {
		return fail()
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || owner.Nlink != 1 {
		return fail()
	}
	expected, _ := hex.DecodeString(digest)
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, max+1))
	if e != nil || n != st.Size() || subtle.ConstantTimeCompare(h.Sum(nil), expected) != 1 {
		return fail()
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return fail()
	}
	return f, nil
}

type qualifiedDiagnosticsRunner struct {
	permit        *migrate.RuntimePermit
	xrayDigest    string
	refreshDigest func() (string, error)
}

func (r qualifiedDiagnosticsRunner) Run(ctx context.Context, c diagnostics.Command) (diagnostics.Result, error) {
	if e := runtimeAuthorityAvailable(r.permit); e != nil {
		return diagnostics.Result{}, e
	}
	if c.Kind != diagnostics.XrayValidate {
		return (diagnostics.ExecRunner{}).Run(ctx, c)
	}
	if c.Unit != "" {
		return diagnostics.Result{}, errors.New("invalid diagnostic Xray command")
	}
	// Execute the verified opened inode, not a path looked up again after
	// checking its digest. Output may contain configuration details, so only
	// expose the exit code to the diagnostics result.
	digest := r.xrayDigest
	if r.refreshDigest != nil {
		var e error
		digest, e = r.refreshDigest()
		if e != nil {
			return diagnostics.Result{}, errors.New("qualified Xray digest refresh unavailable")
		}
	}
	f, e := openQualifiedCore(platform.Xray, digest, 128<<20)
	if e != nil {
		return diagnostics.Result{}, e
	}
	defer f.Close()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "run", "-test", "-c", "/etc/onyx-panel-xray/config.json")
	cmd.Args[0] = platform.Xray
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LANG=C", "LC_ALL=C", "XRAY_LOCATION_ASSET=/opt/onyx-panel/xray"}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.WaitDelay = 2 * time.Second
	if e = cmd.Run(); e != nil {
		if ctx.Err() != nil {
			return diagnostics.Result{}, ctx.Err()
		}
		var result *exec.ExitError
		if errors.As(e, &result) {
			return diagnostics.Result{ExitCode: result.ExitCode()}, nil
		}
		return diagnostics.Result{}, errors.New("qualified diagnostic Xray process unavailable")
	}
	return diagnostics.Result{}, nil
}
func (r qualifiedDiagnosticsRunner) Stream(ctx context.Context, c diagnostics.Command, emit func(string) error) error {
	if e := runtimeAuthorityAvailable(r.permit); e != nil {
		return e
	}
	return (diagnostics.ExecRunner{}).Stream(ctx, c, emit)
}

type qualifiedDiagnosticNetwork struct {
	permit         *migrate.RuntimePermit
	domain, prefix string
	probe          NativeNetworkProber
}

func (n qualifiedDiagnosticNetwork) Resolve(ctx context.Context) ([]netip.Addr, error) {
	if e := runtimeAuthorityAvailable(n.permit); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ips, e := n.probe.publicIPs(ctx, n.domain)
	if e != nil {
		return nil, e
	}
	out := []netip.Addr{}
	for _, ip := range ips {
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			return nil, errors.New("invalid public DNS response")
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}
func (n qualifiedDiagnosticNetwork) CertExpiry(ctx context.Context) (time.Time, error) {
	if e := runtimeAuthorityAvailable(n.permit); e != nil {
		return time.Time{}, e
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ips, e := n.probe.publicIPs(ctx, n.domain)
	if e != nil {
		return time.Time{}, e
	}
	raw, e := n.probe.dialPinned(ctx, ips, "443")
	if e != nil {
		return time.Time{}, e
	}
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{ServerName: n.domain, MinVersion: tls.VersionTLS12})
	if e = c.HandshakeContext(ctx); e != nil {
		return time.Time{}, errors.New("diagnostic TLS verification failed")
	}
	certs := c.ConnectionState().PeerCertificates
	if len(certs) == 0 || len(c.ConnectionState().VerifiedChains) == 0 {
		return time.Time{}, errors.New("verified certificate unavailable")
	}
	return certs[0].NotAfter, nil
}
func (n qualifiedDiagnosticNetwork) Health(ctx context.Context) (int, string, error) {
	if e := runtimeAuthorityAvailable(n.permit); e != nil {
		return 0, "", e
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ips, e := n.probe.publicIPs(ctx, n.domain)
	if e != nil {
		return 0, "", e
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		h, p, e := net.SplitHostPort(address)
		if e != nil || !strings.EqualFold(h, n.domain) || p != "443" {
			return nil, errors.New("diagnostic target changed")
		}
		return n.probe.dialPinned(ctx, ips, p)
	}}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, "GET", "https://"+n.domain+n.prefix+"/__health", nil)
	if e != nil {
		return 0, "", e
	}
	req.Header.Set("User-Agent", "OnyxPanel-Diag")
	res, e := client.Do(req)
	if e != nil {
		return 0, "", errors.New("diagnostic HTTPS request failed")
	}
	defer res.Body.Close()
	b, e := io.ReadAll(io.LimitReader(res.Body, 1025))
	if e != nil || len(b) > 1024 {
		return res.StatusCode, "", errors.New("diagnostic response too large")
	}
	return res.StatusCode, string(b), nil
}

func qualifiedDiagnosticSnapshot(ctx context.Context, permit *migrate.RuntimePermit, p store.Paths) (diagnostics.Snapshot, error) {
	if e := runtimeAuthorityAvailable(permit); e != nil {
		return diagnostics.Snapshot{}, e
	}
	if p != store.Under("/") {
		return diagnostics.Snapshot{}, errors.New("unexpected diagnostic state paths")
	}
	if e := ctx.Err(); e != nil {
		return diagnostics.Snapshot{}, e
	}
	tcp, udp, e := platform.ReadPortInventory("/proc")
	if e != nil {
		return diagnostics.Snapshot{}, e
	}
	result := diagnostics.Snapshot{TCP: tcp, UDP: udp, HysteriaPort: 8443}
	m, e := store.ReadOrEmpty(p.Metrics)
	if e != nil {
		return result, e
	}
	if n := store.Integer(store.Object(m["latest"])["time"]); n > 0 {
		result.LatestMetrics = time.Unix(n, 0)
	}
	if st, e := os.Lstat(p.Traffic); e == nil {
		if !st.Mode().IsRegular() {
			return result, errors.New("invalid diagnostic traffic state")
		}
		result.LatestTraffic = st.ModTime()
	} else if !os.IsNotExist(e) {
		return result, e
	}
	data, e := store.ReadOrEmpty(p.Data)
	if e != nil {
		return result, e
	}
	last := store.Object(store.Object(data["backups"])["last"])
	if store.Boolean(last["ok"]) {
		if n := store.Integer(last["ts"]); n > 0 {
			result.BackupAt = time.Unix(n, 0)
		}
	}
	var disk syscall.Statfs_t
	if e = syscall.Statfs("/", &disk); e != nil {
		return result, e
	}
	if disk.Bsize <= 0 || disk.Blocks > math.MaxUint64/uint64(disk.Bsize) || disk.Bavail > math.MaxUint64/uint64(disk.Bsize) {
		return result, fmt.Errorf("invalid diagnostic disk counters")
	}
	result.DiskTotal = disk.Blocks * uint64(disk.Bsize)
	result.DiskFree = disk.Bavail * uint64(disk.Bsize)
	return result, nil
}
