package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type liveFreshRuntime struct {
	permit   *RuntimePermit
	input    BootstrapInput
	expected map[string]string
	ctl      *qualifiedUpdateController
}

var _ FreshRuntime = (*liveFreshRuntime)(nil)

func (r *liveFreshRuntime) gate() error {
	if r == nil || !ProductionAllowed() {
		return ErrProductionLocked
	}
	if _, ok := r.permit.ReceiptIdentity(); !ok || os.Geteuid() != 0 {
		return ErrProductionLocked
	}
	return nil
}
func accountApproved(a BootstrapAccount) bool {
	switch a.Name {
	case "caddy":
		return a.Group == a.Name && a.Home == "/var/lib/caddy" && a.Shell == "/usr/sbin/nologin" && a.System
	case "tproxy", "mtproxy":
		return a.Group == a.Name && a.Home == "/nonexistent" && a.Shell == "/usr/sbin/nologin" && a.System
	case "xray":
		return a.Group == a.Name && a.Home == "/var/lib/onyx-panel-xray" && a.Shell == "/usr/sbin/nologin" && a.System
	case "onyx-openflux":
		return a.Group == a.Name && a.Home == "/var/lib/onyx-openflux" && a.Shell == "/usr/sbin/nologin" && a.System
	}
	return false
}
func (r *liveFreshRuntime) InspectAccount(ctx context.Context, a BootstrapAccount) (FreshAccountState, error) {
	var s FreshAccountState
	if e := r.gate(); e != nil {
		return s, e
	}
	if e := ctx.Err(); e != nil {
		return s, e
	}
	if !accountApproved(a) {
		return s, errors.New("fresh account not allowlisted")
	}
	g, e := user.LookupGroup(a.Group)
	if e == nil {
		gid, e := strconv.Atoi(g.Gid)
		if e != nil || gid <= 0 || gid >= 1000 {
			return s, errors.New("existing service group not system group")
		}
		s.GroupExists = true
		s.GID = gid
	} else {
		var unknown user.UnknownGroupError
		if !errors.As(e, &unknown) {
			return s, errors.New("cannot establish service group")
		}
	}
	u, e := user.Lookup(a.Name)
	if e == nil {
		uid, e := strconv.Atoi(u.Uid)
		if e != nil || uid <= 0 || uid >= 1000 || !s.GroupExists || u.Gid != strconv.Itoa(s.GID) || u.HomeDir != a.Home {
			return s, errors.New("existing service account metadata differs")
		}
		s.UserExists = true
		s.UID = uid
		// NSS user lookup does not expose shell: read exact local passwd row.
		raw, e := trustedRootFile("/etc/passwd", 1<<20)
		if e != nil {
			return s, e
		}
		found := false
		for _, l := range strings.Split(string(raw), "\n") {
			fields := strings.Split(l, ":")
			if len(fields) == 7 && fields[0] == a.Name {
				if found || fields[2] != u.Uid || fields[3] != u.Gid || fields[5] != a.Home || fields[6] != a.Shell {
					return s, errors.New("service account shell/local identity mismatch")
				}
				found = true
			}
		}
		if !found {
			return s, errors.New("existing service account not local")
		}
	} else {
		var unknown user.UnknownUserError
		if !errors.As(e, &unknown) {
			return s, errors.New("cannot establish service account")
		}
	}
	return s, nil
}
func (r *liveFreshRuntime) accountCommand(ctx context.Context, exe string, a BootstrapAccount, args ...string) error {
	if e := r.gate(); e != nil {
		return e
	}
	if !accountApproved(a) {
		return errors.New("unapproved service account")
	}
	approved := false
	switch exe {
	case "/usr/sbin/groupadd":
		approved = equalFresh(args, "--system", a.Group)
	case "/usr/sbin/useradd":
		approved = equalFresh(args, "--system", "--gid", a.Group, "--home-dir", a.Home, "--shell", a.Shell, "--no-create-home", "--no-user-group", a.Name)
	case "/usr/sbin/userdel":
		approved = equalFresh(args, a.Name)
	case "/usr/sbin/groupdel":
		approved = equalFresh(args, a.Group)
	}
	if !approved {
		return errors.New("unapproved account command")
	}
	_, e := r.exec(ctx, exe, args, nil)
	return e
}
func equalFresh(a []string, b ...string) bool {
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
func (r *liveFreshRuntime) EnsureAccount(ctx context.Context, a BootstrapAccount, old FreshAccountState) error {
	now, e := r.InspectAccount(ctx, a)
	if e != nil || now != old {
		return errors.New("fresh account state changed")
	}
	if !old.GroupExists {
		if e = r.accountCommand(ctx, "/usr/sbin/groupadd", a, "--system", a.Group); e != nil {
			return e
		}
	}
	if !old.UserExists {
		if e = r.accountCommand(ctx, "/usr/sbin/useradd", a, "--system", "--gid", a.Group, "--home-dir", a.Home, "--shell", a.Shell, "--no-create-home", "--no-user-group", a.Name); e != nil {
			return e
		}
	}
	now, e = r.InspectAccount(ctx, a)
	if e != nil || !now.UserExists || !now.GroupExists {
		return errors.New("service account creation not confirmed")
	}
	return nil
}
func (r *liveFreshRuntime) UndoAccount(ctx context.Context, a BootstrapAccount, old FreshAccountState) error {
	now, e := r.InspectAccount(ctx, a)
	if e != nil {
		return e
	}
	if old.UserExists && (!now.UserExists || now.UID != old.UID || now.GID != old.GID) {
		return errors.New("existing account changed during failed install")
	}
	if !old.UserExists && now.UserExists {
		if e = r.accountCommand(ctx, "/usr/sbin/userdel", a, a.Name); e != nil {
			return e
		}
	}
	if !old.GroupExists && now.GroupExists {
		if e = r.accountCommand(ctx, "/usr/sbin/groupdel", a, a.Group); e != nil {
			return e
		}
	}
	end, e := r.InspectAccount(ctx, a)
	if e != nil || end != old {
		return errors.New("service account rollback unconfirmed")
	}
	return nil
}
func (r *liveFreshRuntime) Owner(owner, group string) (int, int, error) {
	if e := r.gate(); e != nil {
		return 0, 0, e
	}
	allowed := func(s string) bool {
		switch s {
		case "root", "caddy", "xray", "tproxy", "mtproxy", "onyx-openflux":
			return true
		}
		return false
	}
	if !allowed(owner) || !allowed(group) {
		return 0, 0, errors.New("unapproved fresh ownership")
	}
	u, e := user.Lookup(owner)
	if e != nil {
		return 0, 0, e
	}
	g, e := user.LookupGroup(group)
	if e != nil {
		return 0, 0, e
	}
	uid, e := strconv.Atoi(u.Uid)
	if e != nil || uid < 0 {
		return 0, 0, errors.New("invalid service UID")
	}
	gid, e := strconv.Atoi(g.Gid)
	if e != nil || gid < 0 {
		return 0, 0, errors.New("invalid service GID")
	}
	return uid, gid, nil
}
func (r *liveFreshRuntime) exec(ctx context.Context, exe string, args []string, input []byte) (string, error) {
	if e := r.gate(); e != nil {
		return "", e
	}
	// Private runtime dispatch validates exact argv before this executor. Never
	// invoke PATH lookup, a shell, or inherit caller-controlled environment.
	p, e := filepath.EvalSymlinks(exe)
	if e != nil {
		return "", errors.New("fixed installation executable unavailable")
	}
	fi, e := os.Lstat(p)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Mode().Perm()&0111 == 0 {
		return "", errors.New("unsafe installation executable")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return "", errors.New("untrusted installation executable")
	}
	if digest, ok := r.expected[exe]; ok {
		b, e := trustedRootFile(p, maxBinary)
		if e != nil || hash(b) != digest {
			return "", errors.New("staged executable identity mismatch")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	execPath := exe
	var verified *os.File
	if exe == CaddyCorePath {
		f, e := OpenPinnedCaddyCore(r.permit)
		if e != nil {
			return "", e
		}
		verified = f
		defer verified.Close()
		execPath = "/proc/self/fd/3"
	} else if exe == WebRelayInstallPath {
		digest, exists := r.expected[exe]
		if !exists {
			return "", errors.New("native WEB relay digest not staged")
		}
		f, e := preflightBinary(exe, digest, maxWebRelaySize)
		if e != nil {
			return "", e
		}
		verified = f
		defer verified.Close()
		execPath = "/proc/self/fd/3"
	}
	cmd := exec.CommandContext(ctx, execPath, args...)
	if verified != nil {
		cmd.ExtraFiles = []*os.File{verified}
	}
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.WaitDelay = 2 * time.Second
	var cleanup func() error
	if exe == CaddyCorePath {
		env, fn, e := NewCaddyValidationEnvironment(r.permit)
		if e != nil {
			return "", e
		}
		cleanup = fn
		cmd.Env = append(cmd.Env, env...)
	}
	if len(input) > 0 {
		cmd.Stdin = bytes.NewReader(input)
	}
	var out, stderr updateCapture
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	e = cmd.Run()
	if cleanup != nil {
		if er := cleanup(); er != nil {
			return "", er
		}
	}
	if e != nil || out.overflow || stderr.overflow || ctx.Err() != nil {
		if exe == SystemctlPath && len(args) == 6 && args[2] == "show" && args[3] == "--property=LoadState" && strings.TrimSpace(out.buf.String()) == "not-found" && !out.overflow && !stderr.overflow && ctx.Err() == nil {
			return out.buf.String(), nil
		}
		return "", errors.New("fixed fresh operation failed")
	}
	return out.buf.String(), nil
}
func (r *liveFreshRuntime) unit(ctx context.Context, verb, u string) error {
	if !freshUnitAllowed(u) || !(verb == "start" || verb == "stop" || verb == "enable" || verb == "disable") {
		return errors.New("unapproved fresh unit action")
	}
	_, e := r.exec(ctx, SystemctlPath, []string{"--no-pager", "--no-ask-password", verb, u}, nil)
	return e
}
func (r *liveFreshRuntime) Start(ctx context.Context, u string) error { return r.unit(ctx, "start", u) }
func (r *liveFreshRuntime) Stop(ctx context.Context, u string) error  { return r.unit(ctx, "stop", u) }
func (r *liveFreshRuntime) Enable(ctx context.Context, u string) error {
	return r.unit(ctx, "enable", u)
}
func (r *liveFreshRuntime) Disable(ctx context.Context, u string) error {
	return r.unit(ctx, "disable", u)
}
func (r *liveFreshRuntime) ReloadUnits(ctx context.Context) error {
	_, e := r.exec(ctx, SystemctlPath, []string{"--no-pager", "--no-ask-password", "daemon-reload"}, nil)
	return e
}
func bootstrapUnitAllowed(name string) bool {
	if freshUnitAllowed(name) {
		return true
	}
	switch name {
	case "onyx-panel-tuic.service", "onyx-panel-awg@.service", "onyx-panel-sync-tls.service", "refresh-mtproxy-config.service", NativeUpdateUnitName, NativeComponentUnitName, NativeSystemJobUnitName, NativeRestoreJobUnitName:
		return true
	}
	return false
}
func (r *liveFreshRuntime) Preflight(ctx context.Context, p BootstrapPlan) error {
	if e := r.gate(); e != nil {
		return e
	}
	d, e := Discover(ctx, DiscoveryOptions{Root: "/"})
	if e != nil || !d.SupportedOS || !d.SupportedArchitecture || !d.Privileged || !d.SystemdMarker || d.Layout.Kind != "fresh" {
		return errors.New("supported clean systemd Linux installation required")
	}
	mandatory := map[string]bool{"systemd": true, "ca-certificates": true, "nftables": true, "iproute2": true, "unbound": true, "unbound-anchor": true}
	for _, v := range d.Packages {
		if v.Installed {
			delete(mandatory, v.Name)
		}
	}
	if len(mandatory) != 0 {
		return errors.New("install required trusted distribution packages before offline installation")
	}
	// Fresh ports must be free; check TCP and UDP textual proc inventory without
	// binding sockets or scanning remote systems.
	wanted := map[int]bool{80: true, 443: true, 2398: true, 8888: true, 8080: true, 8081: true, 8090: true, 10000: true, 10085: true, 10086: true, 10087: true}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, e := os.ReadFile("/proc/net/" + name)
		if e != nil || len(b) > 16<<20 {
			return errors.New("local socket inventory unavailable")
		}
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) < 4 || f[0] == "sl" {
				continue
			}
			_, port, ok := strings.Cut(f[1], ":")
			if !ok {
				continue
			}
			n, e := strconv.ParseUint(port, 16, 16)
			if e != nil {
				return errors.New("socket inventory invalid")
			}
			if wanted[int(n)] && (strings.HasPrefix(name, "udp") || f[3] == "0A") {
				return errors.New("fresh installation port already occupied")
			}
		}
	}
	for _, s := range p.Services {
		if !bootstrapUnitAllowed(s.Name) {
			return errors.New("unapproved bootstrap unit")
		}
		if strings.Contains(s.Name, "@.service") {
			for _, base := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
				if _, e := os.Lstat(filepath.Join(base, s.Name)); !errors.Is(e, os.ErrNotExist) {
					return errors.New("existing template unit blocks fresh installation")
				}
			}
			continue
		}
		raw, e := r.exec(ctx, SystemctlPath, []string{"--no-pager", "--no-ask-password", "show", "--property=LoadState", "--value", s.Name}, nil)
		if e != nil || strings.TrimSpace(raw) != "not-found" {
			return errors.New("fresh installation conflicts with existing systemd unit")
		}
	}
	tables, e := r.nftTables(ctx)
	if e != nil {
		return e
	}
	for _, t := range []string{"inet/onyx_panel", "ip/onyx_awg", "inet/tproxy_backend"} {
		if tables[t] {
			return errors.New("existing owned firewall table blocks fresh installation")
		}
	}
	return nil
}
func (r *liveFreshRuntime) Validate(ctx context.Context, p BootstrapPlan) error {
	// Fixed config paths from renderer; never execute arbitrary supplied args.
	for _, cmd := range []struct {
		path string
		args []string
	}{
		{WebRelayInstallPath, []string{"-check", "-config", "/etc/tproxy-server/config.json", "-profiles-file", "/etc/tproxy-server/profiles.json"}},
		{"/usr/local/bin/caddy", []string{"validate", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"}},
		{"/opt/onyx-panel/xray/xray", []string{"run", "-test", "-config", "/etc/onyx-panel-xray/config.json"}},
		{TUICCorePath, []string{"check", "-c", "/etc/onyx-panel-tuic/config.json"}},
	} {
		if _, e := r.exec(ctx, cmd.path, cmd.args, nil); e != nil {
			return e
		}
	}
	files := []string{"--generators=no", "--man=no", "verify"}
	for _, s := range p.Services {
		if !bootstrapUnitAllowed(s.Name) {
			return errors.New("unapproved bootstrap validator unit")
		}
		files = append(files, "/etc/systemd/system/"+s.Name)
	}
	if _, e := r.exec(ctx, "/usr/bin/systemd-analyze", files, nil); e != nil {
		return e
	}
	if _, e := r.exec(ctx, "/usr/sbin/nft", []string{"--check", "-f", "/etc/tproxy-server/firewall.nft"}, nil); e != nil {
		return e
	}
	return nil
}
func (r *liveFreshRuntime) TLS(ctx context.Context, domain string) ([]byte, []byte, error) {
	if e := r.gate(); e != nil {
		return nil, nil, e
	}
	if !domainValid(domain) || domain != r.input.Domain {
		return nil, nil, errors.New("fresh TLS domain mismatch")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	// Caddy itself owns ACME issuance. The installer observes its actual
	// loopback HTTPS certificate with verified public chain and exact SNI.
	for {
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 3 * time.Second}, Config: &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12}}
		c, e := d.DialContext(ctx, "tcp", "127.0.0.1:443")
		if e == nil {
			tc, ok := c.(*tls.Conn)
			if ok {
				state := tc.ConnectionState()
				if len(state.VerifiedChains) > 0 && len(state.PeerCertificates) > 0 {
					leaf := state.PeerCertificates[0]
					if leaf.VerifyHostname(domain) == nil && leaf.NotAfter.After(time.Now().Add(24*time.Hour)) {
						cert, key, e := freshCaddyPair(ctx, domain, leaf)
						c.Close()
						if e == nil {
							return cert, key, nil
						}
					}
				}
			}
			c.Close()
		}
		timer := time.NewTimer(2 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, nil, errors.New("public-domain ACME/HTTPS qualification not confirmed")
		case <-timer.C:
		}
	}
}
func freshCaddyPair(ctx context.Context, domain string, leaf *x509.Certificate) ([]byte, []byte, error) {
	for _, root := range []string{"/var/lib/caddy/caddy/certificates", "/var/lib/caddy/.local/share/caddy/certificates"} {
		var cert, key []byte
		count := 0
		e := filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if e = ctx.Err(); e != nil {
				return e
			}
			count++
			if count > 8192 {
				return errors.New("Caddy certificate search bound exceeded")
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if d.IsDir() || d.Name() != domain+".crt" || filepath.Base(filepath.Dir(p)) != domain {
				return nil
			}
			b, _, e := read(p, 1<<20)
			if e != nil {
				return nil
			}
			k, mode, e := read(strings.TrimSuffix(p, ".crt")+".key", 1<<20)
			if e != nil || mode&0007 != 0 {
				return nil
			}
			pair, e := tls.X509KeyPair(b, k)
			if e != nil || len(pair.Certificate) == 0 || !bytes.Equal(pair.Certificate[0], leaf.Raw) {
				return nil
			}
			cert, key = b, k
			return filepath.SkipAll
		})
		if e == nil && len(cert) > 0 {
			return cert, key, nil
		}
	}
	return nil, nil, errors.New("verified live Caddy certificate/key not found")
}
func (r *liveFreshRuntime) Health(ctx context.Context, phase, domain, version, digest string) error {
	if e := r.gate(); e != nil {
		return e
	}
	if domain != r.input.Domain || !r.permit.Allows(version, digest) {
		return errors.New("fresh health candidate identity mismatch")
	}
	if e := r.probeNativeWebRelay(ctx); e != nil {
		return e
	}
	switch phase {
	case "candidate":
		return r.ctl.probe(ctx, verifiedUpdateRelease{version, digest}, "/__candidate-health")
	case "final":
		return r.ctl.probe(ctx, verifiedUpdateRelease{version, digest}, "/__health")
	}
	return errors.New("unknown fresh readiness stage")
}

// Verify the exact staged relay is running and answers the private readiness
// endpoint after its local profile backends are available. This is a startup
// integrity/health check, not a proof of Telegram carrier parity.
func (r *liveFreshRuntime) probeNativeWebRelay(ctx context.Context) error {
	digest := r.expected[WebRelayInstallPath]
	if !relayDigestValid(digest) {
		return errors.New("native WEB relay staged digest unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, DisableKeepAlives: true, DisableCompression: true}, Timeout: 2 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	pid := func() (int, error) {
		raw, e := r.exec(ctx, SystemctlPath, []string{"--no-pager", "--no-ask-password", "show", "--property=ActiveState", "--property=MainPID", "tproxy-server.service"}, nil)
		if e != nil {
			return 0, e
		}
		s := map[string]string{}
		for _, ln := range strings.Split(strings.TrimSpace(raw), "\n") {
			k, v, b := strings.Cut(ln, "=")
			if !b || s[k] != "" {
				return 0, errors.New("invalid native WEB relay unit state")
			}
			s[k] = v
		}
		n, e := strconv.Atoi(s["MainPID"])
		if e != nil || n <= 0 || s["ActiveState"] != "active" {
			return 0, errors.New("native WEB relay not active")
		}
		hash, e := runningDigest(n)
		if e != nil || hash != digest {
			return 0, errors.New("native WEB relay running digest mismatch")
		}
		return n, nil
	}
	for {
		n, e := pid()
		if e == nil {
			req, e := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8081/readyz", nil)
			if e != nil {
				return e
			}
			resp, e := client.Do(req)
			if e == nil {
				b, readErr := io.ReadAll(io.LimitReader(resp.Body, 65))
				resp.Body.Close()
				if readErr == nil && resp.StatusCode == http.StatusOK && string(b) == "ok\n" {
					if after, e := pid(); e == nil && after == n {
						return nil
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("native WEB relay readiness or process identity verification failed")
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (r *liveFreshRuntime) nftTables(ctx context.Context) (map[string]bool, error) {
	raw, e := r.exec(ctx, "/usr/sbin/nft", []string{"-j", "list", "tables"}, nil)
	if e != nil {
		return nil, e
	}
	var v struct {
		Nftables []struct {
			Table *struct {
				Family string
				Name   string
			}
		}
	}
	if json.Unmarshal([]byte(raw), &v) != nil || v.Nftables == nil {
		return nil, errors.New("invalid nft table inventory")
	}
	out := map[string]bool{}
	for _, a := range v.Nftables {
		if a.Table != nil {
			out[a.Table.Family+"/"+a.Table.Name] = true
		}
	}
	return out, nil
}
func (r *liveFreshRuntime) RollbackFirewall(ctx context.Context) error {
	tables, e := r.nftTables(ctx)
	if e != nil {
		return e
	}
	for _, v := range [][2]string{{"inet", "onyx_panel"}, {"ip", "onyx_awg"}} {
		if !tables[v[0]+"/"+v[1]] {
			continue
		}
		raw, e := r.exec(ctx, "/usr/sbin/nft", []string{"-j", "list", "table", v[0], v[1]}, nil)
		if e != nil {
			return e
		}
		if !freshOwnedTable(raw, v[0], v[1]) {
			return errors.New("owned firewall changed during fresh rollback; retain recovery journal")
		}
		if _, e = r.exec(ctx, "/usr/sbin/nft", []string{"delete", "table", v[0], v[1]}, nil); e != nil {
			return e
		}
	}
	end, e := r.nftTables(ctx)
	if e != nil || end["inet/onyx_panel"] || end["ip/onyx_awg"] || end["inet/tproxy_backend"] {
		return errors.New("fresh owned firewall rollback not confirmed")
	}
	return nil
}
func freshOwnedTable(raw, family, table string) bool {
	var v struct{ Nftables []map[string]json.RawMessage }
	if json.Unmarshal([]byte(raw), &v) != nil {
		return false
	}
	counts := map[string]int{}
	names := map[string]bool{}
	rules := map[string]bool{}
	for _, o := range v.Nftables {
		if len(o) != 1 {
			return false
		}
		for kind, b := range o {
			if kind == "metainfo" {
				continue
			}
			var x struct {
				Family, Table, Name, Chain, Comment string
				Expr                                []json.RawMessage
				Elem                                []json.RawMessage
			}
			if json.Unmarshal(b, &x) != nil || x.Family != family {
				return false
			}
			counts[kind]++
			switch kind {
			case "table":
				if x.Name != table {
					return false
				}
			case "chain", "set":
				if x.Table != table || names[x.Name] || len(x.Elem) != 0 {
					return false
				}
				names[x.Name] = true
			case "rule":
				if x.Table != table || family != "inet" {
					return false
				}
				expr := string(bytes.Join(func() [][]byte {
					a := [][]byte{}
					for _, v := range x.Expr {
						a = append(a, []byte(v))
					}
					return a
				}(), nil))
				k := x.Comment
				if k == "" {
					if x.Chain != "input" || !strings.Contains(expr, `"drop"`) {
						return false
					}
					if strings.Contains(expr, "ban4") {
						k = "ban4"
					} else if strings.Contains(expr, "ban6") {
						k = "ban6"
					} else {
						return false
					}
				} else if k == "onyx:primary:up" {
					if x.Chain != "output" || !strings.Contains(expr, "2398") || !strings.Contains(expr, `"lo"`) {
						return false
					}
				} else if k == "onyx:primary:down" {
					if x.Chain != "input" || !strings.Contains(expr, "2398") || !strings.Contains(expr, `"lo"`) {
						return false
					}
				} else {
					return false
				}
				if rules[k] {
					return false
				}
				rules[k] = true
			default:
				return false
			}
		}
	}
	if counts["table"] != 1 || counts["chain"] != 2 {
		return false
	}
	if family == "inet" {
		return counts["set"] == 2 && counts["rule"] == 4 && names["input"] && names["output"] && names["ban4"] && names["ban6"]
	}
	return family == "ip" && counts["set"] == 0 && counts["rule"] == 0 && names["forward"] && names["postrouting"]
}

// NewQualifiedFreshInstaller mints the opaque exact binary permit only from
// independent owner trust and a fully signed offline native/bootstrap bundle.
func NewQualifiedFreshInstaller(req FreshInstallRequest) (FreshInstallEngine, error) {
	var zero FreshInstallEngine
	if !ProductionAllowed() {
		return zero, ErrProductionLocked
	}
	if os.Geteuid() != 0 || bytes.Equal(req.Input.ReleasePublicKey, req.Input.QualificationPublicKey) {
		return zero, errors.New("independent fresh trust required")
	}
	if _, e := RenderBootstrap(req.Input); e != nil {
		return zero, e
	}
	m, releaseID, e := req.Release.Verify(req.Input.ReleasePublicKey)
	if e != nil {
		return zero, e
	}
	panel, e := qualifiedUpdateManifest(m)
	if e != nil {
		return zero, e
	}
	relay, e := exactWebRelayArtifact(m)
	if e != nil {
		return zero, e
	}
	toolchain, e := verifyNativeWebRelayArtifact(context.Background(), req.Source, relay)
	if e != nil {
		return zero, e
	}
	if e = verifyOfflineWebRelayQualification(req.Source.Directory, req.Input.QualificationPublicKey, releaseID, SourceFresh, m.Version, relay.SHA256, toolchain, WebRelayInstallNative); e != nil {
		return zero, e
	}
	if e = candidateReceipt(req.Qualification, req.Input.QualificationPublicKey, SourceFresh, m.Version, panel.SHA256); e != nil {
		return zero, e
	}
	b, e := trustedRootFile(filepath.Join(req.Source.Directory, "bin/onyx-panel"), maxBinary)
	if e != nil || hash(b) != panel.SHA256 {
		return zero, errors.New("fresh panel binary identity mismatch")
	}
	permit, e := NewRuntimePermit(RuntimeQualification{Receipt: req.Qualification, TrustedKey: req.Input.QualificationPublicKey, Source: SourceFresh, Target: m.Version, Binary: b})
	if e != nil {
		return zero, e
	}
	ctl := &qualifiedUpdateController{permit: permit, releaseKey: ed25519.PublicKey(req.Input.ReleasePublicKey), qualificationKey: ed25519.PublicKey(req.Input.QualificationPublicKey)}
	r := &liveFreshRuntime{permit: permit, input: req.Input, expected: map[string]string{}, ctl: ctl}
	return FreshInstallEngine{Root: "/", WorkDir: LiveMigrationWorkDir, Runtime: r, permit: permit}, nil
}

// RunLocalQualifiedFreshInstall accepts only explicitly provided private
// installer settings and independently trusted offline receipt files. The
// preview rejects before reading any path.
func RunLocalQualifiedFreshInstall(ctx context.Context, packageDir, inputFile, releaseKeyPath, qualificationFile, qualificationSignature, qualificationKeyPath string, recover bool) (FreshInstallReport, error) {
	var zero FreshInstallReport
	if !ProductionAllowed() {
		return zero, ErrProductionLocked
	}
	if os.Geteuid() != 0 || !filepath.IsAbs(packageDir) || filepath.Clean(packageDir) != packageDir {
		return zero, errors.New("root-owned absolute offline bundle required")
	}
	fi, e := os.Lstat(inputFile)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		return zero, errors.New("private bootstrap input must be mode 0600")
	}
	b, e := trustedRootFile(inputFile, 64<<10)
	if e != nil {
		return zero, e
	}
	// BootstrapInput is flat and must not contain duplicate case-insensitive
	// keys; reject unknown fields and trailing data before interpretation.
	dec := json.NewDecoder(bytes.NewReader(b))
	t, e := dec.Token()
	if e != nil || t != json.Delim('{') {
		return zero, errors.New("invalid private bootstrap input")
	}
	seen := map[string]bool{}
	for dec.More() {
		v, e := dec.Token()
		k, ok := v.(string)
		if e != nil || !ok || seen[strings.ToLower(k)] {
			return zero, errors.New("ambiguous private bootstrap input")
		}
		seen[strings.ToLower(k)] = true
		var value json.RawMessage
		if e = dec.Decode(&value); e != nil {
			return zero, e
		}
	}
	if t, e = dec.Token(); e != nil || t != json.Delim('}') {
		return zero, errors.New("invalid private bootstrap object")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return zero, errors.New("trailing bootstrap data")
	}
	var input BootstrapInput
	dec = json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&input); e != nil {
		return zero, errors.New("invalid private bootstrap input")
	}
	rk, e := trustedRootFile(releaseKeyPath, ed25519.PublicKeySize)
	if e != nil || !bytes.Equal(rk, input.ReleasePublicKey) {
		return zero, errors.New("bootstrap release key differs from independently trusted key")
	}
	qk, e := trustedRootFile(qualificationKeyPath, ed25519.PublicKeySize)
	if e != nil || !bytes.Equal(qk, input.QualificationPublicKey) {
		return zero, errors.New("bootstrap qualification key differs from independently trusted key")
	}
	raw, e := trustedRootFile(filepath.Join(packageDir, "manifest.json"), 1<<20)
	if e != nil {
		return zero, e
	}
	sig, e := trustedRootFile(filepath.Join(packageDir, "manifest.sig"), ed25519.SignatureSize)
	if e != nil {
		return zero, e
	}
	qraw, e := trustedRootFile(qualificationFile, 64<<10)
	if e != nil {
		return zero, e
	}
	qsig, e := trustedRootFile(qualificationSignature, ed25519.SignatureSize)
	if e != nil {
		return zero, e
	}
	req := FreshInstallRequest{Input: input, Release: update.SignedManifest{Manifest: raw, Signature: sig}, Qualification: SignedManifest{Manifest: qraw, Signature: qsig}, Source: update.DirectoryFetcher{Directory: filepath.Join(packageDir, "files")}}
	engine, e := NewQualifiedFreshInstaller(req)
	if e != nil {
		return zero, e
	}
	if recover {
		return zero, engine.Recover(ctx, req)
	}
	return engine.Apply(ctx, req)
}
