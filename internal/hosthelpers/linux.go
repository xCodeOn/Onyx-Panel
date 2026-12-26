// Linux host composition. All methods require a verified opaque permit;
// no production adapter can be acquired in the source preview.
package hosthelpers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const systemctl = "/usr/bin/systemctl"
const nft = "/usr/sbin/nft"
const ip = "/usr/sbin/ip"
const awg = "/usr/local/bin/awg"
const awgGo = "/usr/local/bin/amneziawg-go"
const caddy = migrate.CaddyCorePath
const xray = "/opt/onyx-panel/xray/xray"
const tuic = "/opt/onyx-next/cores/sing-box"
const primaryUnit = "mtproxy.service"

var ifacePattern = regexp.MustCompile(`^wa[a-f0-9]{11}$`)
var awgConfPattern = regexp.MustCompile(`^/etc/onyx-panel/awg/[a-f0-9]{16}\.conf$`)

func eq(a []string, b ...string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func coreUnit(u string) bool { return u == xrayUnit || u == tuicUnit || u == primaryUnit }
func allowedLinux(c Command, foreground bool) bool {
	a := c.Args
	if foreground {
		return c.Executable == awgGo && len(a) == 2 && a[0] == "-f" && ifacePattern.MatchString(a[1])
	}
	switch c.Executable {
	case systemctl:
		return eq(a, "reload", "caddy.service") || len(a) == 2 && a[0] == "restart" && coreUnit(a[1]) || len(a) == 3 && eq(a[:2], "is-active", "--quiet") && coreUnit(a[2]) || len(a) == 4 && eq(a[:3], "show", "--property=LoadState", "--property=ActiveState") && coreUnit(a[3])
	case ip:
		if len(a) == 5 && eq(a[:4], "-o", "link", "show", "dev") {
			return ifacePattern.MatchString(a[4])
		}
		if len(a) == 3 && eq(a[:2], "link", "delete") {
			return ifacePattern.MatchString(a[2])
		}
		if len(a) == 5 && eq(a[:2], "address", "replace") && a[3] == "dev" && ifacePattern.MatchString(a[4]) {
			p, e := netip.ParsePrefix(a[2])
			return e == nil && p.Addr().Is4() && p.Bits() == 30
		}
		if len(a) == 7 && eq(a[:3], "link", "set", "mtu") && eq(a[4:6], "up", "dev") && ifacePattern.MatchString(a[6]) {
			n, e := strconv.Atoi(a[3])
			return e == nil && strconv.Itoa(n) == a[3] && n >= 1024 && n <= 1420
		}
	case awg:
		return len(a) == 3 && a[0] == "setconf" && ifacePattern.MatchString(a[1]) && awgConfPattern.MatchString(a[2]) && a[1] == "wa"+filepath.Base(a[2])[:11]
	case caddy:
		return eq(a, "validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile")
	case xray:
		return eq(a, "run", "-test", "-config", "/etc/onyx-panel-xray/config.json")
	case tuic:
		return eq(a, "check", "-c", "/etc/onyx-panel-tuic/config.json")
	case nft:
		return eq(a, "-j", "list", "tables") || eq(a, "--check", "-f", "-") || eq(a, "-f", "-")
	}
	return false
}

type limitedOutput struct {
	buf      bytes.Buffer
	overflow bool
}

func (w *limitedOutput) Write(b []byte) (int, error) {
	n := len(b)
	remain := 64<<10 - w.buf.Len()
	if len(b) > remain {
		w.overflow = true
		b = b[:remain]
	}
	_, _ = w.buf.Write(b)
	return n, nil
}

type linuxRuntime struct {
	permit     *migrate.RuntimePermit
	tuicDigest string
	xrayDigest string
}

func (r *linuxRuntime) gate() error {
	if r == nil {
		return migrate.ErrProductionLocked
	}
	return helperRoot("/", r.permit)
}
func safeRootExecutable(path string) error {
	p, e := filepath.EvalSymlinks(path)
	if e != nil {
		return errors.New("fixed executable unavailable")
	}
	for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
		i, e := os.Lstat(dir)
		st, ok := func() (*syscall.Stat_t, bool) {
			if e != nil {
				return nil, false
			}
			v, ok := i.Sys().(*syscall.Stat_t)
			return v, ok
		}()
		if e != nil || !ok || !i.IsDir() || i.Mode().Perm()&0022 != 0 || st.Uid != 0 {
			return errors.New("unsafe executable parent")
		}
		if dir == "/" {
			break
		}
	}
	i, e := os.Lstat(p)
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0022 != 0 || i.Mode().Perm()&0111 == 0 {
		return errors.New("unsafe executable")
	}
	st, ok := i.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return errors.New("unsafe executable ownership")
	}
	return nil
}
func (r *linuxRuntime) invoke(ctx context.Context, c Command, foreground bool, input []byte) (int, []byte, error) {
	if e := r.gate(); e != nil {
		return -1, nil, e
	}
	if !allowedLinux(c, foreground) || len(input) > 0 && !(c.Executable == nft && (eq(c.Args, "--check", "-f", "-") || eq(c.Args, "-f", "-")) && bytes.Equal(input, []byte(initialNFT))) {
		return -1, nil, errors.New("host helper command not allowed")
	}
	if e := safeRootExecutable(c.Executable); e != nil {
		return -1, nil, e
	}
	if c.Executable == xray {
		b, _, e := readRegular(xray, 128<<20, false)
		if e != nil || sha(b) != r.xrayDigest {
			return -1, nil, errors.New("Xray executable does not match approved binary digest")
		}
	}
	if c.Executable == tuic {
		b, _, e := readRegular(tuic, 128<<20, false)
		if e != nil || sha(b) != r.tuicDigest {
			return -1, nil, errors.New("TUIC binary does not match signed approved digest")
		}
	}
	if c.Executable == awg {
		if _, _, e := readRegular(c.Args[2], 64<<10, true); e != nil {
			return -1, nil, e
		}
	}
	// AWG foreground deliberately binds process lifetime to systemd; all other
	// commands have strict deadlines, bounded output and no inherited environment.
	if !foreground {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
	}
	exe := c.Executable
	var verified *os.File
	if exe == caddy {
		f, e := migrate.OpenPinnedCaddyCore(r.permit)
		if e != nil {
			return -1, nil, e
		}
		verified = f
		defer verified.Close()
		exe = "/proc/self/fd/3"
	}
	cmd := exec.CommandContext(ctx, exe, c.Args...)
	if verified != nil {
		cmd.ExtraFiles = []*os.File{verified}
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=cat", "SYSTEMD_COLORS=0"}
	var cleanup func() error
	if c.Executable == caddy {
		env, fn, e := migrate.NewCaddyValidationEnvironment(r.permit)
		if e != nil {
			return -1, nil, e
		}
		cleanup = fn
		cmd.Env = append(cmd.Env, env...)
	}
	if len(input) > 0 {
		cmd.Stdin = bytes.NewReader(input)
	}
	var stdout, stderr limitedOutput
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	e := cmd.Run()
	if cleanup != nil {
		if er := cleanup(); er != nil {
			return -1, nil, er
		}
	}
	if ctx.Err() != nil {
		return -1, nil, ctx.Err()
	}
	if stdout.overflow || stderr.overflow {
		return -1, nil, errors.New("host helper output limit exceeded")
	}
	if e != nil {
		var status *exec.ExitError
		if errors.As(e, &status) {
			return status.ExitCode(), nil, nil
		}
		return -1, nil, errors.New("host helper execution failed")
	}
	return 0, stdout.buf.Bytes(), nil
}
func (r *linuxRuntime) Run(ctx context.Context, c Command) error {
	code, _, e := r.invoke(ctx, c, false, nil)
	if e != nil {
		return e
	}
	if code != 0 {
		return errors.New("host helper command rejected")
	}
	return nil
}
func (r *linuxRuntime) Foreground(ctx context.Context, c Command) error {
	code, _, e := r.invoke(ctx, c, true, nil)
	if e != nil {
		return e
	}
	if code != 0 {
		return errors.New("AWG daemon exited unsuccessfully")
	}
	return nil
}
func (r *linuxRuntime) InterfaceReady(ctx context.Context, name string) (bool, error) {
	code, out, e := r.invoke(ctx, Command{ip, []string{"-o", "link", "show", "dev", name}}, false, nil)
	if e != nil {
		return false, e
	}
	if code == 1 {
		return false, nil
	}
	if code != 0 {
		return false, errors.New("interface query failed")
	}
	return len(out) > 0, nil
}
func (r *linuxRuntime) Wait(ctx context.Context, d time.Duration) error {
	if e := r.gate(); e != nil {
		return e
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func (r *linuxRuntime) CoreActive(ctx context.Context, u string) (bool, error) {
	code, b, e := r.invoke(ctx, Command{systemctl, []string{"show", "--property=LoadState", "--property=ActiveState", u}}, false, nil)
	if e != nil || code != 0 {
		return false, errors.New("service health status unavailable")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || fields[k] != "" {
			return false, errors.New("ambiguous service status")
		}
		fields[k] = v
	}
	if fields["LoadState"] != "loaded" {
		return false, errors.New("required service not loaded")
	}
	switch fields["ActiveState"] {
	case "active":
		return true, nil
	case "inactive", "failed":
		return false, nil
	default:
		return false, errors.New("service transitional state; retry")
	}
}
func (r *linuxRuntime) RestartCore(ctx context.Context, u string) error {
	return r.Run(ctx, Command{systemctl, []string{"restart", u}})
}
func (r *linuxRuntime) HealthCore(ctx context.Context, u string) error {
	if !coreUnit(u) {
		return errors.New("invalid health unit")
	}
	port := 10085
	if u == tuicUnit {
		port = 10086
	} else if u == primaryUnit {
		port = 2398
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		active, e := r.CoreActive(ctx, u)
		if e != nil {
			return e
		}
		if active {
			d := net.Dialer{Timeout: time.Second}
			c, e := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if e == nil {
				c.Close()
				return nil
			}
		}
		if e = r.Wait(ctx, 250*time.Millisecond); e != nil {
			return errors.New("service active/listener confirmation timed out")
		}
	}
}
func (r *linuxRuntime) ValidateCore(ctx context.Context, u string) error {
	switch u {
	case xrayUnit:
		return r.Run(ctx, Command{xray, []string{"run", "-test", "-config", "/etc/onyx-panel-xray/config.json"}})
	case tuicUnit:
		return r.Run(ctx, Command{tuic, []string{"check", "-c", "/etc/onyx-panel-tuic/config.json"}})
	default:
		return errors.New("invalid TLS validation unit")
	}
}
func (r *linuxRuntime) CaptureCounters(ctx context.Context, units []string) error {
	if e := r.gate(); e != nil {
		return e
	}
	for _, u := range units {
		if !coreUnit(u) {
			return errors.New("counter capture unit not allowed")
		}
	}
	// Same atomic collector and generation-aware state as native panel; a
	// missing observation is an error, never a fabricated zero/reset.
	return (platform.TrafficCollector{Commands: platform.LinuxExecutor{Root: "/", AllowHost: true, Permit: r.permit, TUICCoreSHA256: r.tuicDigest, XrayCoreSHA256: r.xrayDigest}, Paths: store.LegacyPaths(), TUICStatsAddress: "127.0.0.1:10086"}).Collect(ctx)
}
func (r *linuxRuntime) PrimaryActive(ctx context.Context) (bool, error) {
	return r.CoreActive(ctx, primaryUnit)
}
func (r *linuxRuntime) CapturePrimaryCounters(ctx context.Context) error {
	return r.CaptureCounters(ctx, []string{primaryUnit})
}
func (r *linuxRuntime) RestartPrimary(ctx context.Context) error {
	return r.RestartCore(ctx, primaryUnit)
}
func (r *linuxRuntime) HealthPrimary(ctx context.Context) error {
	return r.HealthCore(ctx, primaryUnit)
}
func (r *linuxRuntime) ValidateCaddy(ctx context.Context) error {
	return r.Run(ctx, Command{caddy, []string{"validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"}})
}
func (r *linuxRuntime) ReloadCaddy(ctx context.Context) error {
	return r.Run(ctx, Command{systemctl, []string{"reload", "caddy.service"}})
}
func (r *linuxRuntime) ProbeLiveCertificate(ctx context.Context, domain string) ([]byte, error) {
	if r == nil {
		return nil, migrate.ErrProductionLocked
	}
	if e := externalHelperRoot("/", r.permit); e != nil {
		return nil, e
	}
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12}}
	c, e := d.DialContext(ctx, "tcp", "127.0.0.1:443")
	if e != nil {
		return nil, errors.New("verified local TLS probe failed")
	}
	defer c.Close()
	tc, ok := c.(*tls.Conn)
	if !ok {
		return nil, errors.New("TLS connection unavailable")
	}
	s := tc.ConnectionState()
	if len(s.PeerCertificates) < 1 || len(s.VerifiedChains) == 0 {
		return nil, errors.New("TLS peer not verified")
	}
	return append([]byte(nil), s.PeerCertificates[0].Raw...), nil
}
func (r *linuxRuntime) FetchPublic(ctx context.Context, u string, max int) ([]byte, error) {
	if r == nil {
		return nil, migrate.ErrProductionLocked
	}
	if e := externalHelperRoot("/", r.permit); e != nil {
		return nil, e
	}
	if u != TelegramRoutingURL || max != maxRouting {
		return nil, errors.New("public fetch not allowed")
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second, DisableCompression: true}
	defer tr.CloseIdleConnections()
	h := &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	req, e := http.NewRequestWithContext(ctx, "GET", u, nil)
	if e != nil {
		return nil, e
	}
	resp, e := h.Do(req)
	if e != nil {
		return nil, errors.New("official HTTPS fetch failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.ContentLength > int64(max) {
		return nil, errors.New("invalid routing response")
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, int64(max)+1))
	if e != nil || len(b) > max {
		return nil, errors.New("routing response exceeds limit")
	}
	return b, nil
}

const initialNFT = `create table inet onyx_panel
create chain inet onyx_panel input { type filter hook input priority -20; policy accept; }
create chain inet onyx_panel output { type filter hook output priority -20; policy accept; }
create set inet onyx_panel ban4 { type ipv4_addr; flags dynamic,timeout; timeout 24h; }
create set inet onyx_panel ban6 { type ipv6_addr; flags dynamic,timeout; timeout 24h; }
add rule inet onyx_panel input ip saddr @ban4 counter drop
add rule inet onyx_panel input ip6 saddr @ban6 counter drop
add rule inet onyx_panel output oifname "lo" tcp dport 2398 counter comment "onyx:primary:up"
add rule inet onyx_panel input iifname "lo" tcp sport 2398 counter comment "onyx:primary:down"
create table ip onyx_awg
create chain ip onyx_awg forward { type filter hook forward priority -20; policy accept; }
create chain ip onyx_awg postrouting { type nat hook postrouting priority srcnat; policy accept; }
`

func (r *linuxRuntime) OwnedTableExists(ctx context.Context) (bool, error) {
	code, b, e := r.invoke(ctx, Command{nft, []string{"-j", "list", "tables"}}, false, nil)
	if e != nil || code != 0 {
		return false, errors.New("nft table inventory unavailable")
	}
	var v struct {
		Nftables []struct {
			Table *struct {
				Family string
				Name   string
			}
		}
	}
	if json.Unmarshal(b, &v) != nil || v.Nftables == nil {
		return false, errors.New("invalid nft table inventory")
	}
	a, c := 0, 0
	for _, n := range v.Nftables {
		if n.Table == nil {
			continue
		}
		if n.Table.Family == "inet" && n.Table.Name == "onyx_panel" {
			a++
		}
		if n.Table.Family == "ip" && n.Table.Name == "onyx_awg" {
			c++
		}
	}
	if a == 0 && c == 0 {
		return false, nil
	}
	if a == 1 && c == 1 {
		return true, nil
	}
	return false, errors.New("partial/ambiguous owned table inventory")
}
func (r *linuxRuntime) ApplyInitialOwnedTable(ctx context.Context) error {
	exists, e := r.OwnedTableExists(ctx)
	if e != nil {
		return e
	}
	if exists {
		return errors.New("existing firewall preserved")
	}
	for _, args := range [][]string{{"--check", "-f", "-"}, {"-f", "-"}} {
		code, _, e := r.invoke(ctx, Command{nft, args}, false, []byte(initialNFT))
		if e != nil || code != 0 {
			return errors.New("initial atomic nft transaction rejected")
		}
	}
	return nil
}

// RunQualified dispatches only after the parent panel permit and helper
// executable's independently signed artifact digest are validated by caller.
func readInstallerDigest(path string) (string, error) {
	fi, e := os.Lstat(path)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		return "", errors.New("installer digest metadata unavailable")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Nlink != 1 {
		return "", errors.New("installer digest ownership invalid")
	}
	raw, _, e := readRegular(path, 128, true)
	if e != nil {
		return "", e
	}
	d := strings.TrimSpace(string(raw))
	if !validDigest(d) || strings.ToLower(d) != d || strings.Trim(d, "0") == "" {
		return "", errors.New("installer digest invalid")
	}
	return d, nil
}

func RunQualified(ctx context.Context, p *migrate.RuntimePermit, mode string, args []string) error {
	if e := helperRoot("/", p); e != nil {
		return e
	}
	if !ValidInvocation(mode, args) {
		return errors.New("invalid host helper invocation")
	}
	if mode == "tls-sync" || mode == "refresh-mtproxy" {
		if e := externalHelperRoot("/", p); e != nil {
			return e
		}
		lock, e := migrate.AcquireInstallerLock(ctx, "/", p)
		if e != nil {
			return e
		}
		defer lock.Close()
		for _, marker := range []string{"/opt/onyx-next/.onyx-update-journal.json", filepath.Join(migrate.LiveMigrationWorkDir, "release-migration.json")} {
			if _, e = os.Lstat(marker); e == nil {
				return errors.New("release maintenance pending")
			} else if !errors.Is(e, os.ErrNotExist) {
				return e
			}
		}
	}

	digest, e := readInstallerDigest(migrate.TUICDigestPath)
	if e != nil {
		return e
	}
	xd, e := readInstallerDigest(migrate.XrayDigestPath)
	if e != nil {
		return e
	}
	r := &linuxRuntime{permit: p, tuicDigest: digest, xrayDigest: xd}
	switch mode {
	case "awg-run":
		return (AWG{Root: "/", Runtime: r, permit: p}).Run(ctx, args[0])
	case "awg-up":
		return (AWG{Root: "/", Runtime: r, permit: p}).Up(ctx, args[0])
	case "awg-down":
		return (AWG{Root: "/", Runtime: r, permit: p}).Down(ctx, args[0])
	case "tls-sync":
		m := "sync"
		if len(args) == 1 {
			m = args[0]
		}
		_, e = (TLS{Root: "/", Runtime: r, permit: p}).Sync(ctx, m)
		return e
	case "refresh-mtproxy":
		_, e = (Refresh{Root: "/", Runtime: r, permit: p}).Run(ctx)
		return e
	case "firewall-init":
		_, e = firewallInit(ctx, "/", r, p)
		return e
	}
	return errors.New("unsupported host helper")
}

var uidPattern = regexp.MustCompile(`^[a-f0-9]{16}$`)

func ValidInvocation(mode string, args []string) bool {
	switch mode {
	case "awg-run", "awg-up", "awg-down":
		return len(args) == 1 && uidPattern.MatchString(args[0])
	case "tls-sync":
		return len(args) == 0 || len(args) == 1 && (args[0] == "--maintain" || args[0] == "--force")
	case "refresh-mtproxy", "firewall-init":
		return len(args) == 0
	}
	return false
}

// BinaryDigest uses SHA-256 on exact bytes; no filename string is authority.
func BinaryDigest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
