package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

// QualifiedRuntimeMetadata contains installation-only values, including the
// private bridge key. Never serialize it to a health response or log.
type QualifiedRuntimeMetadata struct {
	Core           platform.QualifiedCoreInput
	MTProtoHost    string
	OpenFluxSHA256 string
}

func runtimeOwned(path string, max int, mode uint32, optional bool) ([]byte, bool, error) {
	// The leaf may be missing for optional metadata; require its parent to be
	// trusted even then. The opened leaf itself must be nonlinked and root owned.
	parent := filepath.Dir(path)
	if e := trustedRootParents(parent); e != nil {
		return nil, false, e
	}
	st, e := os.Lstat(parent)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return nil, false, errors.New("runtime metadata directory untrusted")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 {
		return nil, false, errors.New("runtime metadata directory untrusted")
	}
	b, m, exists, o, e := readAppOwned("/", path, max, 0022)
	if e != nil || (!exists && !optional) || exists && (o == nil || o.UID != 0 || m != mode || mode == 0600 && o.GID != 0 || mode == 0640 && o.GID != int(owner.Gid)) {
		return nil, false, errors.New("runtime metadata unavailable or untrusted")
	}
	return b, exists, nil
}
func parseRuntimeDigest(b []byte) (string, error) {
	s := strings.TrimSpace(string(b))
	if !validCoreDigest(s) {
		return "", errors.New("invalid runtime core digest")
	}
	return s, nil
}
func parseRuntimeBridgePort(b []byte) (int, error) {
	s := strings.TrimSpace(string(b))
	p, e := strconv.Atoi(s)
	if e != nil || strconv.Itoa(p) != s || !protocols.TUICBridgeReserved(p) {
		return 0, errors.New("invalid reserved bridge port")
	}
	return p, nil
}
func validateRuntimeBridgeConfig(raw []byte, port int) (bool, error) {
	var doc struct {
		Inbounds []struct {
			Tag, Listen, Protocol string
			Port                  json.Number
		}
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	if e := d.Decode(&doc); e != nil {
		return false, errors.New("invalid Xray runtime config")
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return false, errors.New("invalid Xray runtime configuration tail")
	}
	found := false
	for _, in := range doc.Inbounds {
		n, e := strconv.Atoi(string(in.Port))
		if in.Tag == "tuic-bridge" {
			if found || e != nil || n != port || in.Listen != "127.0.0.1" || in.Protocol != "vless" {
				return false, errors.New("inconsistent configured bridge inbound")
			}
			found = true
		} else if e == nil && n == port {
			return false, errors.New("reserved bridge port conflicts with Xray inbound")
		}
	}
	return found, nil
}
func runtimeCertificateReady(cert, key []byte, domain string, now time.Time) error {
	pair, e := tls.X509KeyPair(cert, key)
	if e != nil || len(pair.Certificate) == 0 {
		return errors.New("TLS certificate/key mismatch")
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil || leaf.VerifyHostname(domain) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return errors.New("TLS certificate not valid for configured domain or time")
	}
	return nil
}

// LoadQualifiedRuntimeMetadata reads only fixed installer-owned metadata.
// This does not confer qualification; the permit must already be valid and
// the release gate open before any filesystem or process access.
func LoadQualifiedRuntimeMetadata(ctx context.Context, p *migrate.RuntimePermit, domain string) (QualifiedRuntimeMetadata, error) {
	return loadQualifiedRuntimeMetadata(ctx, p, domain, nil, false)
}

// LoadQualifiedRuntimeMetadataForRecovery is reserved for the external restore
// worker after it has verified the root-owned journal and exact prior artifact
// hash. The snapshot can establish old bridge configuration, not listener
// ownership: the actual current process and all matching sockets are still
// verified, and the current protected candidate is also checked.
func LoadQualifiedRuntimeMetadataForRecovery(ctx context.Context, p *migrate.RuntimePermit, domain string, priorXray []byte) (QualifiedRuntimeMetadata, error) {
	return loadQualifiedRuntimeMetadata(ctx, p, domain, priorXray, true)
}
func loadQualifiedRuntimeMetadata(ctx context.Context, p *migrate.RuntimePermit, domain string, priorXray []byte, recovery bool) (out QualifiedRuntimeMetadata, err error) {
	defer func() {
		if err != nil {
			out = QualifiedRuntimeMetadata{}
		}
	}()
	if recovery {
		if e := qualificationAvailable(p); e != nil {
			return out, e
		}
	} else {
		if e := runtimeAuthorityAvailable(p); e != nil {
			return out, e
		}
	}
	if e := ctx.Err(); e != nil {
		return out, e
	}
	if recovery && (len(priorXray) == 0 || len(priorXray) > 64<<20) {
		return out, errors.New("verified prior Xray snapshot required for recovery")
	}
	if os.Geteuid() != 0 || len(domain) > 253 || !networkHostRE.MatchString(domain) {
		return out, errors.New("invalid runtime metadata context")
	}
	get := func(path string, max int) ([]byte, error) {
		b, _, e := runtimeOwned(path, max, 0600, false)
		return b, e
	}
	var e error
	x, e := get(migrate.XrayDigestPath, 128)
	if e != nil {
		return out, e
	}
	out.Core.XrayCoreSHA256, e = parseRuntimeDigest(x)
	if e != nil {
		return out, e
	}
	x, e = get(migrate.TUICDigestPath, 128)
	if e != nil {
		return out, e
	}
	out.Core.TUICCoreSHA256, e = parseRuntimeDigest(x)
	if e != nil {
		return out, e
	}
	x, e = get("/etc/onyx-panel/xray-path", 128)
	if e != nil {
		return out, e
	}
	out.Core.XrayPath, e = protocols.ValidateXrayPath(strings.TrimSpace(string(x)))
	if e != nil {
		return out, e
	}
	x, e = get("/etc/onyx-panel/mtproto-host", 512)
	if e != nil {
		return out, e
	}
	out.MTProtoHost = strings.TrimSpace(string(x))
	if out.MTProtoHost != "" && net.ParseIP(out.MTProtoHost) == nil && (!networkHostRE.MatchString(out.MTProtoHost) || len(out.MTProtoHost) > 253) {
		return out, errors.New("invalid configured MTProto host")
	}
	x, e = get(migrate.TUICBridgeKeyPath, 32)
	if e != nil || len(x) != 32 {
		return out, errors.New("invalid installation bridge key")
	}
	out.Core.TUICBridgeKey = x
	x, e = get(migrate.TUICBridgePortPath, 16)
	if e != nil {
		return out, e
	}
	out.Core.TUICBridgePort, e = parseRuntimeBridgePort(x)
	if e != nil {
		return out, e
	}
	x, e = get(migrate.OpenFluxDigestPath, 128)
	if e != nil {
		return out, e
	}
	out.OpenFluxSHA256, e = parseRuntimeDigest(x)
	if e != nil {
		return out, e
	}
	flux, e := openQualifiedCore(fluxCore, out.OpenFluxSHA256, 256<<20)
	if e != nil {
		return out, e
	}
	flux.Close()
	out.Core.Permit = p
	executor := platform.LinuxExecutor{Root: "/", AllowHost: true, Permit: p, XrayCoreSHA256: out.Core.XrayCoreSHA256, TUICCoreSHA256: out.Core.TUICCoreSHA256}
	out.Core.TUICVersion, e = installedTUICVersion(ctx, out.Core.TUICCoreSHA256)
	if e != nil {
		return out, e
	}
	// Current Xray configuration is root-owned, readable by its service group.
	raw, _, e := runtimeOwned(host.XrayConfig, 64<<20, 0640, false)
	if e != nil {
		return out, e
	}
	activeInbound, e := runtimeBridgeClassification(raw, priorXray, out.Core.TUICBridgePort, recovery)
	if e != nil {
		return out, e
	}
	tcp, udp, e := platform.ReadPortInventory("/proc")
	if e != nil {
		return out, e
	}
	out.Core.TUICBridgeOccupied = []int{}
	for _, n := range tcp {
		if !protocols.TUICBridgeReserved(n) {
			continue
		}
		if n == out.Core.TUICBridgePort && activeInbound {
			if e = verifyRuntimeBridgeListener(ctx, executor, n); e != nil {
				return out, e
			}
			continue
		}
		out.Core.TUICBridgeOccupied = append(out.Core.TUICBridgeOccupied, n)
	}
	for _, n := range udp {
		if protocols.TUICBridgeReserved(n) {
			out.Core.TUICBridgeOccupied = append(out.Core.TUICBridgeOccupied, n)
		}
	}
	for _, n := range out.Core.TUICBridgeOccupied {
		if n == out.Core.TUICBridgePort {
			return out, errors.New("selected bridge port already occupied")
		}
	}
	out.Core.Certificate = "/etc/onyx-panel-xray/tls/domain.crt"
	out.Core.CertificateKey = "/etc/onyx-panel-xray/tls/domain.key"
	cert, cok, e := runtimeOwned(out.Core.Certificate, 1<<20, 0640, true)
	if e != nil {
		return out, e
	}
	key, kok, e := runtimeOwned(out.Core.CertificateKey, 1<<20, 0640, true)
	if e != nil {
		return out, e
	}
	if cok != kok {
		return out, errors.New("incomplete TLS certificate pair")
	}
	if cok {
		if e = runtimeCertificateReady(cert, key, domain, time.Now()); e != nil {
			return out, e
		}
		out.Core.TLSReady = true
	}
	_, out.Core.Unbound, e = runtimeOwned(systemUnbound, 4096, 0600, true)
	if e != nil {
		return out, e
	}
	return out, nil
}

func verifyRuntimeBridgeListener(ctx context.Context, ex platform.LinuxExecutor, port int) error {
	// A configured inbound alone is insufficient to exclude an occupied port.
	// Confirm systemd's active Xray PID, exact installed executable inode, and
	// the loopback listening socket held by that process.
	res, e := ex.Run(ctx, platform.Command{Executable: platform.Systemctl, Args: []string{"show", "--property=MainPID", "--property=ActiveState", host.XrayUnit}})
	if e != nil || res.Code != 0 {
		return errors.New("bridge listener owner unavailable")
	}
	pid := 0
	active := false
	for _, line := range strings.Split(res.Stdout, "\n") {
		if strings.HasPrefix(line, "MainPID=") {
			pid, _ = strconv.Atoi(strings.TrimPrefix(line, "MainPID="))
		}
		if line == "ActiveState=active" {
			active = true
		}
	}
	f, e := openQualifiedCore(platform.Xray, ex.XrayCoreSHA256, 128<<20)
	if e != nil {
		return e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil {
		return e
	}
	pi, e := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if e != nil || pid <= 0 || !active || !os.SameFile(fi, pi) || !runtimeOwnsBridgeListener(pid, port) {
		return errors.New("selected bridge port listener not owned by verified Xray")
	}
	return nil
}

func installedTUICVersion(ctx context.Context, digest string) (string, error) {
	f, e := openQualifiedCore(platform.SingBox, digest, 256<<20)
	if e != nil {
		return "", e
	}
	defer f.Close()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/proc/self/fd/3", "version")
	c.Args[0] = platform.SingBox
	c.ExtraFiles = []*os.File{f}
	c.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LANG=C", "LC_ALL=C"}
	c.WaitDelay = 2 * time.Second
	var b bytes.Buffer
	c.Stdout = &runtimeVersionWriter{b: &b}
	c.Stderr = io.Discard
	if e = c.Run(); e != nil || protocols.VerifyTUICStatsBuild(b.String()) != nil {
		return "", errors.New("installed sing-box feature verification failed")
	}
	return b.String(), nil
}

type runtimeVersionWriter struct{ b *bytes.Buffer }

func (w *runtimeVersionWriter) Write(p []byte) (int, error) {
	if w.b.Len()+len(p) > 4096 {
		return 0, errors.New("version output too large")
	}
	return w.b.Write(p)
}

// All listening sockets for the reserved port must be exact IPv4 loopback
// listeners held by the verified Xray PID (no wildcard/IPv6/reuseport peer).
func runtimeBridgeSocketRows(raw string, port int, ipv6 bool) ([]string, error) {
	lines := strings.Split(raw, "\n")
	if len(lines) == 0 || !strings.Contains(lines[0], "local_address") {
		return nil, errors.New("invalid kernel socket inventory")
	}
	result := []string{}
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 10 {
			return nil, errors.New("invalid kernel socket row")
		}
		_, p, ok := strings.Cut(fields[1], ":")
		n, e := strconv.ParseUint(p, 16, 16)
		if !ok || e != nil {
			return nil, errors.New("invalid kernel socket port")
		}
		if int(n) != port || fields[3] != "0A" {
			continue
		}
		if ipv6 || fields[1] != fmt.Sprintf("0100007F:%04X", port) {
			return nil, errors.New("reserved bridge listener is not private loopback")
		}
		result = append(result, "socket:["+fields[9]+"]")
	}
	return result, nil
}
func runtimeOwnsBridgeListener(pid, port int) bool {
	sockets := map[string]bool{}
	for _, name := range []string{"tcp", "tcp6"} {
		f, e := os.Open("/proc/net/" + name)
		if os.IsNotExist(e) && name == "tcp6" {
			continue
		}
		if e != nil {
			return false
		}
		raw, e := io.ReadAll(io.LimitReader(f, (8<<20)+1))
		f.Close()
		if e != nil || len(raw) > 8<<20 {
			return false
		}
		rows, e := runtimeBridgeSocketRows(string(raw), port, name == "tcp6")
		if e != nil {
			return false
		}
		for _, s := range rows {
			sockets[s] = true
		}
	}
	if len(sockets) == 0 {
		return false
	}
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	fds, e := os.ReadDir(dir)
	if e != nil {
		return false
	}
	for _, f := range fds {
		target, e := os.Readlink(filepath.Join(dir, f.Name()))
		if e == nil {
			delete(sockets, target)
		}
	}
	return len(sockets) == 0
}

func runtimeBridgeClassification(current, prior []byte, port int, recovery bool) (bool, error) {
	active, currentErr := validateRuntimeBridgeConfig(current, port)
	if !recovery {
		return active, currentErr
	}
	if len(prior) == 0 || len(prior) > 64<<20 {
		return false, errors.New("verified prior Xray snapshot required for recovery")
	}
	old, e := validateRuntimeBridgeConfig(prior, port)
	if e != nil {
		return false, e
	}
	// Recovery can inspect a protected but rejected candidate artifact. Invalid
	// candidate bytes never authorize ownership; only the authenticated prior
	// can be used, still subject to the actual verified Xray socket checks.
	// If neither is a valid bridge, any occupied selected port fails below.
	if currentErr != nil {
		return old, nil
	}
	return active || old, nil
}
