package migrate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

func preflightDigest(b []byte) (string, error) {
	s := strings.TrimSpace(string(b))
	if !hashValid(s) || strings.ToLower(s) != s || strings.Trim(s, "0") == "" || string(b) != s && string(b) != s+"\n" {
		return "", errors.New("noncanonical installed core digest")
	}
	return s, nil
}

// Legacy node federation keys are installation-bound bearer values. Validate
// before stopping Python; never mint, rotate or reserialize existing bytes.
func preflightLegacyNodeKey(b []byte) error {
	v := strings.TrimSpace(string(b))
	raw, e := base64.RawURLEncoding.Strict().DecodeString(v)
	if e != nil || len(raw) != 32 || len(v) != 43 || base64.RawURLEncoding.EncodeToString(raw) != v {
		return errors.New("legacy node API key missing or invalid; preserve before migration")
	}
	return nil
}
func preflightBridgePort(b []byte) (int, error) {
	s := strings.TrimSpace(string(b))
	n, e := strconv.Atoi(s)
	if e != nil || strconv.Itoa(n) != s || !protocols.TUICBridgeReserved(n) || string(b) != s && string(b) != s+"\n" {
		return 0, errors.New("noncanonical reserved bridge port")
	}
	return n, nil
}
func preflightOpen(path string, mode os.FileMode, gid int, max int64) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || max <= 0 {
		return nil, errors.New("invalid preflight path")
	}
	missing := false
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		fi, e := os.Lstat(dir)
		if errors.Is(e, os.ErrNotExist) && dir != "/" {
			missing = true
			continue
		}
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return nil, errors.New("unsafe preflight parent")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return nil, errors.New("untrusted preflight parent")
		}
		if dir == "/" {
			break
		}
	}
	if missing {
		return nil, os.ErrNotExist
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	fail := func() (*os.File, error) { f.Close(); return nil, errors.New("untrusted preflight file metadata") }
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != mode || fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || fi.Size() <= 0 || fi.Size() > max {
		return fail()
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || int(st.Gid) != gid || st.Nlink != 1 {
		return fail()
	}
	return f, nil
}
func preflightRead(path string, mode os.FileMode, gid, max int) ([]byte, error) {
	f, e := preflightOpen(path, mode, gid, int64(max))
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e != nil || len(b) > max {
		return nil, errors.New("preflight file exceeds size limit")
	}
	return b, nil
}
func preflightBinary(path, digest string, max int64) (*os.File, error) {
	f, e := preflightOpen(path, 0755, 0, max)
	if e != nil {
		return nil, e
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, max+1))
	if e != nil || n < 100000 || n > max || hex.EncodeToString(h.Sum(nil)) != digest {
		f.Close()
		return nil, errors.New("installed core digest mismatch")
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func preflightGroup(name string) (int, error) {
	g, e := user.LookupGroup(name)
	if e != nil {
		return 0, errors.New("prequalified service group unavailable")
	}
	id, e := strconv.Atoi(g.Gid)
	if e != nil || id <= 0 {
		return 0, errors.New("invalid prequalified service group")
	}
	return id, nil
}
func preflightObject(raw []byte) (protocols.Object, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var m protocols.Object
	if d.Decode(&m) != nil || m == nil {
		return nil, errors.New("invalid preprovisioned JSON object")
	}
	var tail any
	if d.Decode(&tail) != io.EOF {
		return nil, errors.New("invalid preprovisioned JSON tail")
	}
	return m, nil
}
func preflightRows(v any) ([]protocols.Object, error) {
	r, ok := v.([]any)
	if !ok {
		return nil, errors.New("invalid preprovisioned registry array")
	}
	out := make([]protocols.Object, 0, len(r))
	for _, item := range r {
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			return nil, errors.New("invalid preprovisioned registry row")
		}
		out = append(out, m)
	}
	return out, nil
}
func normalizedPreflight(o protocols.Object) (protocols.Object, error) {
	b, e := json.Marshal(o)
	if e != nil {
		return nil, e
	}
	return preflightObject(b)
}

// Check exact renderer contract for all managed Xray and TUIC inbounds and
// independent-accounting metadata. Legacy TUIC in Xray is always rejected,
// even with zero TUIC profiles. Other valid Xray routing/Reality policy is
// deliberately not regenerated here (may contain previously pinned addresses).
func validatePreprovisionedDualCore(xray, tuic, registry, panel, relay profilesObject, key []byte, port int, path string, unbound bool) error {
	if !nonZero(key, 32) || !protocols.TUICBridgeReserved(port) {
		return errors.New("invalid per-install bridge material")
	}
	users, e := preflightRows(registry["users"])
	if e != nil {
		return e
	}
	if _, e = preflightRows(registry["subscriptions"]); e != nil {
		return e
	}
	seen := map[string]bool{}
	for _, u := range users {
		id, ok := u["id"].(string)
		if !ok || id == "" || seen[id] {
			return errors.New("ambiguous user registry")
		}
		seen[id] = true
		if v, exists := u["enabled"]; exists {
			if _, ok := v.(bool); !ok {
				return errors.New("invalid profile enabled flag")
			}
		}
	}
	bypass, _ := panel["bypass"].(map[string]any)
	cfg := protocols.XrayRenderConfig{Path: path, TLSReady: true, Unbound: unbound, Bypass: bypass, TUICManagedExternally: true, TUICStatsAddress: "127.0.0.1:10086", TUICBridgeKey: key, TUICBridgePort: port, TUICBridgeOccupied: []int{}}
	expectX, e := protocols.RenderXray(cfg, users)
	if e != nil {
		return errors.New("registry incompatible with native Xray renderer")
	}
	wantRows, e := preflightRows(expectX["inbounds"])
	if e != nil {
		return e
	}
	currentRows, e := preflightRows(xray["inbounds"])
	if e != nil {
		return e
	}
	expected := map[string]protocols.Object{}
	for _, i := range wantRows {
		tag, _ := i["tag"].(string)
		expected[tag] = i
	}
	got := map[string]bool{}
	for _, i := range currentRows {
		tag, _ := i["tag"].(string)
		proto, _ := i["protocol"].(string)
		if tag == "" || got[tag] || proto == "tuic" || tag == "tuic5" {
			return errors.New("legacy or duplicate Xray inbound requires independent conversion")
		}
		got[tag] = true
		if expectedInbound, ok := expected[tag]; ok {
			if !reflect.DeepEqual(i, expectedInbound) {
				return errors.New("native managed Xray inbound differs from registry")
			}
		} else if tag == "vless-xhttp" || tag == "hysteria2" || tag == "tuic-bridge" {
			return errors.New("stale managed Xray inbound")
		}
	}
	for tag := range expected {
		if !got[tag] {
			return errors.New("managed Xray inbound missing")
		}
	}
	for _, k := range []string{"api", "stats", "policy"} {
		if !reflect.DeepEqual(xray[k], expectX[k]) {
			return errors.New("Xray accounting metadata not native-compatible")
		}
	}
	wantTUIC, e := protocols.RenderTUIC(cfg, users)
	if e != nil {
		return errors.New("registry incompatible with separate TUIC renderer")
	}
	if wantTUIC != nil {
		if !reflect.DeepEqual(tuic, wantTUIC) {
			return errors.New("separate TUIC config differs from authenticated native renderer")
		}
	} else {
		empty := protocols.Object{"inbounds": []any{}}
		bootstrap := protocols.Object{"log": protocols.Object{"level": "warn"}, "inbounds": []any{}, "outbounds": []any{protocols.Object{"type": "direct", "tag": "direct"}}}
		if !reflect.DeepEqual(tuic, empty) && !reflect.DeepEqual(tuic, bootstrap) {
			return errors.New("inactive TUIC config must have no listener")
		}
	}
	wantRelay, e := protocols.RenderRelayProfiles(relay, users)
	if e == nil {
		wantRelay, e = normalizedPreflight(wantRelay)
	}
	if e != nil || !reflect.DeepEqual(wantRelay, relay) {
		return errors.New("relay managed profiles differ from registry")
	}
	return nil
}

type profilesObject = protocols.Object

type preflightVersionBuffer struct{ bytes.Buffer }

func (w *preflightVersionBuffer) Write(p []byte) (int, error) {
	if w.Len()+len(p) > 4096 {
		return 0, errors.New("core version too large")
	}
	return w.Buffer.Write(p)
}

const preflightXrayUnit = "onyx-panel-xray.service"
const preflightTUICUnit = "onyx-panel-tuic.service"

// Overrides are only prospective digest metadata produced by the separately
// verified installer asset plan. They cannot select another binary path or
// bypass verification of installed bytes and an existing pin is authoritative.
func preflightInstalledDualCore(ctx context.Context, r *SystemdRunner, optionalOverrides ...map[string][]byte) error {
	if !LiveExecutionAllowed() {
		return ErrProductionLocked
	}
	if len(optionalOverrides) > 1 {
		return errors.New("ambiguous prospective digest metadata")
	}
	var p migrationMetadataProvision
	if len(optionalOverrides) == 1 {
		p.Files = optionalOverrides[0]
	}
	for path := range p.Files {
		if !preflightDigestPath(path) {
			return errors.New("unexpected prospective digest metadata")
		}
	}
	return preflightProspectiveDualCore(ctx, r, p)
}

// A prospective plan is read-only and can supply otherwise missing dormant
// TUIC artifacts. Exact signed staged core identity remains installer-owned;
// active migration is deliberately a separate transaction, not this path.
func preflightProspectiveDualCore(ctx context.Context, r *SystemdRunner, p migrationMetadataProvision) error {
	if !LiveExecutionAllowed() {
		return ErrProductionLocked
	}
	if r == nil {
		return ErrProductionLocked
	}
	if _, ok := r.permit.AuthorityIdentity(); !ok {
		return ErrProductionLocked
	}
	overlays := p.Files
	dormant := p.CorePath != "" || p.CreateCoreDir || p.CreateTUICUnit
	for path, b := range overlays {
		switch path {
		case XrayDigestPath, TUICDigestPath, OpenFluxDigestPath:
			if _, e := preflightDigest(b); e != nil {
				return e
			}
		case TUICBridgeKeyPath:
			if !nonZero(b, 32) {
				return errors.New("invalid prospective bridge key")
			}
			dormant = true
		case TUICBridgePortPath:
			if _, e := preflightBridgePort(b); e != nil {
				return e
			}
			dormant = true
		case dormantTUICConfigPath:
			m, e := preflightObject(b)
			if e != nil {
				return e
			}
			rows, e := preflightRows(m["inbounds"])
			if e != nil || len(rows) != 0 {
				return errors.New("prospective TUIC must be dormant")
			}
			dormant = true
		case dormantTUICUnitPath:
			if !p.CreateTUICUnit || string(b) != NativeTUICUnitContent() {
				return errors.New("invalid planned dormant native unit")
			}
			dormant = true
		default:
			return errors.New("unexpected prospective migration metadata")
		}
	}
	if p.CorePath == "" && p.CoreDigest != "" || p.CorePath != "" && !hashValid(p.CoreDigest) {
		return errors.New("invalid prospective core identity")
	}

	caddy, e := openPinnedCaddyAt("/", 0)
	if e != nil {
		return e
	}
	caddy.Close()
	meta := func(p string, n int) ([]byte, error) { return preflightRead(p, 0600, 0, n) }
	legacyKey, e := meta("/var/lib/onyx-panel/api.key", 128)
	if e != nil {
		return errors.New("legacy node API key missing or invalid; preserve before migration")
	}
	if e = preflightLegacyNodeKey(legacyKey); e != nil {
		return e
	}
	xrayDigest := ""
	for _, pin := range []struct {
		path, binary string
		limit        int64
		version      bool
	}{{XrayDigestPath, "/opt/onyx-panel/xray/xray", 128 << 20, false}, {TUICDigestPath, TUICCorePath, 256 << 20, true}, {OpenFluxDigestPath, "/opt/onyx-panel/openflux/openflux", 256 << 20, false}} {
		b, e := meta(pin.path, 128)
		digest, e := preflightDigestMetadata(pin.path, b, e, overlays)
		if e != nil {
			return e
		}
		if pin.path == XrayDigestPath {
			xrayDigest = digest
		}
		binaryPath := pin.binary
		if pin.path == TUICDigestPath && p.CorePath != "" {
			if p.CoreDigest != digest {
				return errors.New("staged TUIC digest does not match planned pin")
			}
			if _, e := os.Lstat(TUICCorePath); !errors.Is(e, os.ErrNotExist) {
				return errors.New("installed TUIC core appeared outside plan")
			}
			binaryPath = p.CorePath
		}
		f, e := preflightBinary(binaryPath, digest, pin.limit)
		if e != nil {
			return e
		}
		if pin.version {
			vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			cmd := exec.CommandContext(vctx, "/proc/self/fd/3", "version")
			cmd.Args[0] = pin.binary
			cmd.ExtraFiles = []*os.File{f}
			cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
			var out preflightVersionBuffer
			cmd.Stdout = &out
			cmd.Stderr = io.Discard
			cmd.WaitDelay = 2 * time.Second
			e = cmd.Run()
			cancel()
			if e != nil || protocols.VerifyTUICStatsBuild(out.String()) != nil {
				f.Close()
				return errors.New("separate TUIC installed core lacks required stats feature")
			}
		}
		f.Close()
	}
	readProspective := func(path string, mode os.FileMode, gid, max int) ([]byte, error) {
		b, e := preflightRead(path, mode, gid, max)
		planned, ok := overlays[path]
		if !ok {
			return b, e
		}
		if !errors.Is(e, os.ErrNotExist) {
			return nil, errors.New("planned metadata target is not absent")
		}
		return append([]byte(nil), planned...), nil
	}
	b, e := readProspective(TUICBridgePortPath, 0600, 0, 16)
	if e != nil {
		return errors.New("native TUIC bridge port not provisioned")
	}
	port, e := preflightBridgePort(b)
	if e != nil {
		return e
	}
	key, e := readProspective(TUICBridgeKeyPath, 0600, 0, 32)
	if e != nil || !nonZero(key, 32) {
		return errors.New("native TUIC bridge key not independently provisioned")
	}
	b, e = meta("/etc/onyx-panel/xray-path", 128)
	if e != nil {
		return errors.New("native Xray path not provisioned")
	}
	path, e := protocols.ValidateXrayPath(strings.TrimSpace(string(b)))
	if e != nil {
		return e
	}
	xgid, e := preflightGroup("xray")
	if e != nil {
		return e
	}
	rgid, e := preflightGroup("tproxy")
	if e != nil {
		return e
	}
	inputs := []struct {
		path string
		mode os.FileMode
		gid  int
	}{{"/etc/onyx-panel-xray/config.json", 0640, xgid}, {"/etc/onyx-panel-tuic/config.json", 0640, xgid}, {"/etc/onyx-panel/users.json", 0600, 0}, {"/var/lib/onyx-panel/data.json", 0600, 0}, {"/etc/tproxy-server/profiles.json", 0400, rgid}, {"/etc/tproxy-server/config.json", 0640, rgid}}
	docs := make([]profilesObject, 0, len(inputs))
	for _, i := range inputs {
		raw, e := readProspective(i.path, i.mode, i.gid, 64<<20)
		if e != nil {
			return errors.New("native compatible registry or core config unavailable")
		}
		m, e := preflightObject(raw)
		if e != nil {
			return e
		}
		docs = append(docs, m)
	}
	_, e = meta("/etc/onyx-panel/unbound.enabled", 4096)
	unbound := e == nil
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return errors.New("invalid Unbound marker")
	}
	if dormant {
		if e = dormantTUICEligible(docs[2], docs[0]); e != nil {
			return e
		}
	}
	unit, e := readProspective(dormantTUICUnitPath, 0644, 0, 64<<10)
	if e != nil || string(unit) != NativeTUICUnitContent() {
		return errors.New("native TUIC unit not independently provisioned")
	}
	if e = validatePreprovisionedDualCore(docs[0], docs[1], docs[2], docs[3], docs[4], key, port, path, unbound); e != nil {
		return e
	}
	rows, e := preflightRows(docs[1]["inbounds"])
	if e != nil {
		return e
	}
	if len(rows) == 0 {
		if e = preflightDormantTUICUnit(ctx, r, p.CreateTUICUnit); e != nil {
			return e
		}
	}
	return preflightBridgeOwnership(ctx, r, docs[0], port, xrayDigest)
}

// Return every selected port socket inode. Any UDP binding or non-loopback
// TCP listener is a foreign collision, regardless of apparent service owner.
func preflightBridgeRows(raw string, port int, ipv6, udp bool) ([]string, error) {
	lines := strings.Split(raw, "\n")
	if len(lines) == 0 || !strings.Contains(lines[0], "local_address") {
		return nil, errors.New("malformed kernel socket table")
	}
	rows := []string{}
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 10 {
			return nil, errors.New("malformed kernel socket row")
		}
		_, p, ok := strings.Cut(f[1], ":")
		n, e := strconv.ParseUint(p, 16, 16)
		if !ok || e != nil {
			return nil, errors.New("malformed socket port")
		}
		if int(n) != port {
			continue
		}
		if udp {
			return nil, errors.New("reserved bridge port has a UDP collision")
		}
		if f[3] != "0A" {
			continue
		}
		if ipv6 || f[1] != fmt.Sprintf("0100007F:%04X", port) {
			return nil, errors.New("reserved bridge port not exclusively private IPv4 loopback")
		}
		rows = append(rows, "socket:["+f[9]+"]")
	}
	return rows, nil
}
func preflightBridgeOwnership(ctx context.Context, r *SystemdRunner, xray protocols.Object, port int, digest string) error {
	if !LiveExecutionAllowed() || r == nil {
		return ErrProductionLocked
	}
	if _, ok := r.permit.AuthorityIdentity(); !ok {
		return ErrProductionLocked
	}
	in, e := preflightRows(xray["inbounds"])
	if e != nil {
		return e
	}
	expected := false
	for _, v := range in {
		if v["tag"] == "tuic-bridge" {
			expected = true
		}
	}
	sockets := map[string]bool{}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, e := os.Open("/proc/net/" + name)
		if errors.Is(e, os.ErrNotExist) && strings.HasSuffix(name, "6") {
			continue
		}
		if e != nil {
			return errors.New("kernel port inventory unavailable")
		}
		raw, e := io.ReadAll(io.LimitReader(f, (8<<20)+1))
		f.Close()
		if e != nil || len(raw) > 8<<20 {
			return errors.New("kernel port inventory unavailable")
		}
		rows, e := preflightBridgeRows(string(raw), port, strings.HasSuffix(name, "6"), strings.HasPrefix(name, "udp"))
		if e != nil {
			return e
		}
		for _, s := range rows {
			sockets[s] = true
		}
	}
	if !expected {
		if len(sockets) > 0 {
			return errors.New("reserved bridge port already occupied")
		}
		return nil
	}
	if len(sockets) == 0 {
		return errors.New("preprovisioned active bridge has no listener")
	}
	a, e := r.call(ctx, "show", "--property=ActiveState", "--value", preflightXrayUnit)
	if e != nil || strings.TrimSpace(string(a.Stdout)) != "active" {
		return errors.New("preprovisioned Xray listener inactive")
	}
	p, e := r.call(ctx, "show", "--property=MainPID", "--value", preflightXrayUnit)
	if e != nil {
		return e
	}
	pid, e := strconv.Atoi(strings.TrimSpace(string(p.Stdout)))
	if e != nil || pid <= 0 {
		return errors.New("Xray listener PID unavailable")
	}
	binary, e := preflightBinary("/opt/onyx-panel/xray/xray", digest, 128<<20)
	if e != nil {
		return e
	}
	defer binary.Close()
	expectedFile, e := binary.Stat()
	if e != nil {
		return e
	}
	running, e := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if e != nil || !os.SameFile(expectedFile, running) {
		return errors.New("Xray running process not verified executable")
	}
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	fds, e := os.ReadDir(dir)
	if e != nil {
		return errors.New("Xray listener ownership unavailable")
	}
	for _, entry := range fds {
		target, e := os.Readlink(filepath.Join(dir, entry.Name()))
		if e == nil {
			delete(sockets, target)
		}
	}
	if len(sockets) != 0 {
		return errors.New("selected bridge port has foreign listener")
	}
	return nil
}

func preflightDigestPath(path string) bool {
	return path == XrayDigestPath || path == TUICDigestPath || path == OpenFluxDigestPath
}
func preflightDigestMetadata(path string, installed []byte, readErr error, overlays map[string][]byte) (string, error) {
	if !preflightDigestPath(path) {
		return "", errors.New("unexpected digest metadata path")
	}
	proposed, ok := overlays[path]
	if readErr != nil {
		if !errors.Is(readErr, os.ErrNotExist) || !ok {
			return "", errors.New("prequalified core digest unavailable")
		}
		return preflightDigest(proposed)
	}
	current, e := preflightDigest(installed)
	if e != nil {
		return "", e
	}
	if ok {
		candidate, e := preflightDigest(proposed)
		if e != nil || candidate != current {
			return "", errors.New("existing core pin differs from prospective metadata")
		}
	}
	return current, nil
}

// Dormant provision cannot shadow an active/stale vendor unit. New unit is
// deliberately never enabled or started. Postpublication before daemon-reload
// may still report not-found, but never active, enabled, or nonzero MainPID.
func validateDormantTUICUnitState(load, active, pid, enabled string, creating bool) error {
	if active != "inactive" || pid != "0" || load != "loaded" && load != "not-found" || creating && load != "not-found" {
		return errors.New("dormant TUIC service active or ambiguous")
	}
	if enabled != "" && enabled != "disabled" && enabled != "not-found" {
		return errors.New("dormant TUIC service unexpectedly enabled")
	}
	if load == "loaded" && enabled != "disabled" {
		return errors.New("loaded dormant TUIC unit lacks disabled receipt")
	}
	return nil
}
func preflightDormantTUICUnit(ctx context.Context, r *SystemdRunner, creating bool) error {
	if !LiveExecutionAllowed() || r == nil {
		return ErrProductionLocked
	}
	if _, ok := r.permit.AuthorityIdentity(); !ok {
		return ErrProductionLocked
	}
	values := []string{}
	for _, p := range []string{"LoadState", "ActiveState", "MainPID", "UnitFileState"} {
		v, e := r.call(ctx, "show", "--property="+p, "--value", preflightTUICUnit)
		if e != nil {
			return errors.New("dormant TUIC service state unavailable")
		}
		values = append(values, strings.TrimSpace(string(v.Stdout)))
	}
	return validateDormantTUICUnitState(values[0], values[1], values[2], values[3], creating)
}
