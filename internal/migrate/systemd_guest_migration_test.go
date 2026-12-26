//go:build linux

package migrate

// Opt-in integration in a deliberately disconnected, disposable systemd VM.
// This exercises the real signed ReleaseMigrationEngine with fixture receipts,
// actual systemd panel/timer processes and the original 3.1.5 Python Handler.
// It does not exercise ProductionAllowed(), grant a production qualification,
// change real Onyx system units, or run the old host-mutating worker startup.
import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const guestMarker = "/run/onyx-qa-disposable-guest"
const guestMarkerContent = "ONYX_QA_DISPOSABLE_GUEST_V1\n"
const guestPanelPrefix = "/panel-test"
const guestPanelDomain = "example.test"

func requireDisposableGuest(t *testing.T) {
	t.Helper()
	if os.Getenv("ONYX_GUEST_MIGRATION") != "1" {
		t.Skip("requires explicit disposable, disconnected systemd guest opt-in")
	}
	if os.Geteuid() != 0 || ProductionAllowed() {
		t.Fatal("requires root in fixture-only build")
	}
	b, err := os.ReadFile("/proc/1/comm")
	if err != nil || strings.TrimSpace(string(b)) != "systemd" {
		t.Fatal("guest PID1 must be real systemd")
	}
	fi, err := os.Lstat(guestMarker)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		t.Fatal("missing private disposable guest marker")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Nlink != 1 {
		t.Fatal("invalid disposable guest marker ownership")
	}
	b, err = os.ReadFile(guestMarker)
	if err != nil || string(b) != guestMarkerContent {
		t.Fatal("invalid disposable guest marker")
	}
	virt, err := exec.Command("/usr/bin/systemd-detect-virt").Output()
	if err != nil || strings.TrimSpace(string(virt)) != "qemu" {
		t.Fatal("guest must be QEMU")
	}
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) != 1 || ifs[0].Name != "lo" || ifs[0].Flags&net.FlagLoopback == 0 || ifs[0].Flags&net.FlagUp == 0 {
		t.Fatal("guest must have only an active loopback interface")
	}
}

func guestEnvPath(t *testing.T, name string) string {
	t.Helper()
	p := os.Getenv(name)
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, " \r\n\x00\"'\\$%") {
		t.Fatalf("%s must be an absolute unambiguous fixture path", name)
	}
	return p
}

func guestCmd(ctx context.Context, exe string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, exe, args...)
	c.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat", "PYTHONDONTWRITEBYTECODE=1"}
	return c.CombinedOutput()
}

func mustGuestCmd(t *testing.T, ctx context.Context, exe string, args ...string) []byte {
	t.Helper()
	b, err := guestCmd(ctx, exe, args...)
	if err != nil {
		t.Fatalf("guest fixture command failed: %s (%v): %s", filepath.Base(exe), err, b)
	}
	return b
}

// guestSystemd executes only mapped names, never actual Onyx units. The
// rendered fixture unit stays byte-for-byte in the private tree; only its
// ExecStart is translated to the fixture root / private loopback port.
type guestSystemd struct {
	root, prefix, wrapper, addr string
	oldUnit, newUnit            []byte
	files                       map[string]bool
	names                       map[string]string
	panelUnit, sentinelUnit     string
}

func newGuestSystemd(t *testing.T, root, wrapper string, port int, oldUnit []byte) *guestSystemd {
	t.Helper()
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	prefix := "onyx-qa-migration-" + hex.EncodeToString(nonce) + "-"
	newUnit, err := RenderReleaseUnit(oldUnit)
	if err != nil {
		t.Fatal(err)
	}
	g := &guestSystemd{root: root, prefix: prefix, wrapper: wrapper, addr: fmt.Sprintf("127.0.0.1:%d", port), oldUnit: oldUnit, newUnit: newUnit, files: map[string]bool{}, names: map[string]string{}}
	g.names[PanelService] = prefix + "panel.service"
	g.panelUnit = g.names[PanelService]
	g.sentinelUnit = prefix + "data-plane-sentinel.service"
	for _, n := range append(append([]string{}, maintenanceTimers...), writeServices...) {
		g.names[n] = prefix + strings.TrimPrefix(n, "onyx-panel-")
	}
	// Never remove or touch any unit not created by this harness. Cleanup also
	// works when a subtest terminates at the first failing assertion.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if t.Failed() && g.files[g.panelUnit] {
			if b, e := guestCmd(ctx, "/usr/bin/journalctl", "--no-pager", "-u", g.panelUnit, "-n", "35"); e == nil {
				if len(b) > 8192 {
					b = b[len(b)-8192:]
				}
				t.Logf("fixture panel journal: %s", b)
			}
		}
		for _, timer := range maintenanceTimers {
			n := g.names[timer]
			if g.files[n] {
				if b, e := guestCmd(ctx, SystemctlPath, "stop", n); e != nil {
					t.Errorf("guest timer cleanup: %v %s", e, b)
				}
			}
		}
		for n := range g.files {
			if strings.HasSuffix(n, ".timer") {
				continue
			}
			if b, e := guestCmd(ctx, SystemctlPath, "stop", n); e != nil {
				t.Errorf("guest service cleanup: %v %s", e, b)
			}
		}
		for n := range g.files {
			if e := os.Remove(filepath.Join("/run/systemd/system", n)); e != nil {
				t.Errorf("guest unit cleanup: %v", e)
			}
		}
		if len(g.files) > 0 {
			if b, e := guestCmd(ctx, SystemctlPath, "daemon-reload"); e != nil {
				t.Errorf("guest daemon cleanup: %v %s", e, b)
			}
		}
	})
	return g
}

func (g *guestSystemd) putUnit(name, content string) error {
	if !strings.HasPrefix(name, g.prefix) || filepath.Base(name) != name {
		return errors.New("non-fixture unit name")
	}
	p := filepath.Join("/run/systemd/system", name)
	if g.files[name] {
		return write(p, []byte(content), 0644)
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	g.files[name] = true
	_, err = io.WriteString(f, content)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func (g *guestSystemd) renderPanel() error {
	unit, err := os.ReadFile(filepath.Join(g.root, unitRel))
	if err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(g.addr)
	if err != nil {
		return err
	}
	var start string
	switch {
	case bytes.Equal(unit, g.oldUnit):
		start = "/usr/bin/python3 " + g.wrapper + " " + g.root + " " + port
	case bytes.Equal(unit, g.newUnit):
		start = filepath.Join(g.root, "opt/onyx-next/current/bin/onyx-panel") + " --root " + g.root + " --listen " + g.addr + " --panel-path " + guestPanelPrefix + " --domain " + guestPanelDomain
	default:
		return errors.New("guest fixture unit changed outside migration")
	}
	text := "[Unit]\nDescription=Onyx QA private panel fixture\n[Service]\nType=simple\nRestart=no\nTimeoutStopSec=15s\nEnvironment=PYTHONDONTWRITEBYTECODE=1\nWorkingDirectory=" + filepath.Join(g.root, "opt/onyx-panel") + "\nExecStart=" + start + "\nNoNewPrivileges=true\nProtectSystem=strict\nReadWritePaths=" + g.root + "\nProtectHome=yes\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n"
	return g.putUnit(g.panelUnit, text)
}

func (g *guestSystemd) initialize(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := g.renderPanel(); err != nil {
		t.Fatal(err)
	}
	for _, timer := range maintenanceTimers {
		n := g.names[timer]
		service := strings.TrimSuffix(n, ".timer") + ".service"
		// These real timers will not fire during the bounded migration. No
		// actual Onyx jobs or host services are executed in the fixture.
		if err := g.putUnit(service, "[Unit]\nDescription=Onyx QA timer target\n[Service]\nType=oneshot\nExecStart=/bin/true\n"); err != nil {
			t.Fatal(err)
		}
		if err := g.putUnit(n, "[Unit]\nDescription=Onyx QA real maintenance timer\n[Timer]\nOnActiveSec=1d\nUnit="+service+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.putUnit(g.sentinelUnit, "[Unit]\nDescription=Onyx QA separate unaffected process sentinel\n[Service]\nType=simple\nExecStart=/bin/sleep infinity\nRestart=no\n"); err != nil {
		t.Fatal(err)
	}
	mustGuestCmd(t, ctx, SystemctlPath, "daemon-reload")
	mustGuestCmd(t, ctx, SystemctlPath, "start", g.panelUnit, g.sentinelUnit, g.names[maintenanceTimers[0]], g.names[maintenanceTimers[2]])
}

// Implement the actual fixed command contract consumed by SystemdRunner.
func (g *guestSystemd) Run(ctx context.Context, s CommandSpec) (CommandResult, error) {
	if s.Executable != SystemctlPath || s.FixtureRoot != g.root || len(s.Args) < 3 || s.Args[0] != "--no-pager" || s.Args[1] != "--no-ask-password" {
		return CommandResult{}, errors.New("unexpected guest systemctl scope")
	}
	a := append([]string(nil), s.Args...)
	if len(a) == 3 && a[2] == "daemon-reload" {
		if err := g.renderPanel(); err != nil {
			return CommandResult{}, err
		}
	} else if (len(a) == 4 && (a[2] == "start" || a[2] == "stop")) || (len(a) == 6 && a[2] == "show") {
		name, found := g.names[a[len(a)-1]]
		if !found {
			return CommandResult{}, errors.New("attempted real/unknown service operation")
		}
		a[len(a)-1] = name
	} else {
		return CommandResult{}, errors.New("unexpected guest systemctl verb")
	}
	cmd := exec.CommandContext(ctx, s.Executable, a...)
	cmd.Env = s.Environment
	out, err := cmd.Output()
	if err != nil {
		// systemd versions differ in exit status for absent optional units.
		// Only accept the actual not-found LoadState, not a fabricated state.
		if len(a) == 6 && a[2] == "show" && a[3] == "--property=LoadState" && strings.TrimSpace(string(out)) == "not-found" {
			return CommandResult{Stdout: out}, nil
		}
		return CommandResult{}, fmt.Errorf("real mapped systemctl failed: %s %w", a[2], err)
	}
	return CommandResult{Stdout: out}, nil
}

func (g *guestSystemd) property(ctx context.Context, unit, prop string) (string, error) {
	if !g.files[unit] {
		return "", errors.New("unknown guest unit")
	}
	out, err := guestCmd(ctx, SystemctlPath, "--no-pager", "show", "--property="+prop, "--value", unit)
	return strings.TrimSpace(string(out)), err
}

func (g *guestSystemd) mainPID(ctx context.Context, unit string) (int, error) {
	v, err := g.property(ctx, unit, "MainPID")
	pid, conv := strconv.Atoi(v)
	if err != nil || conv != nil || pid <= 1 {
		return 0, fmt.Errorf("fixture MainPID not valid: %v %v", err, conv)
	}
	return pid, nil
}
func (g *guestSystemd) pid(t *testing.T, ctx context.Context, unit string) int {
	t.Helper()
	pid, err := g.mainPID(ctx, unit)
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

func (g *guestSystemd) checkTimers(ctx context.Context) error {
	for i, timer := range maintenanceTimers {
		want := "active"
		if i == 1 {
			want = "inactive"
		}
		actual, err := g.property(ctx, g.names[timer], "ActiveState")
		if err != nil || actual != want {
			return fmt.Errorf("real timer state did not return to initial value: %s = %s want %s", timer, actual, want)
		}
	}
	return nil
}
func (g *guestSystemd) assertTimers(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := g.checkTimers(ctx); err != nil {
		t.Fatal(err)
	}
}

func guestHTTP(ctx context.Context, method, address, path, cookie, body string) (int, []byte, []*http.Cookie, error) {
	c := &http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := http.NewRequestWithContext(ctx, method, "http://"+address+guestPanelPrefix+path, strings.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	r.Header.Set("Accept-Language", "ru-RU")
	r.Header.Set("User-Agent", "Onyx disposable migration QA")
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Onyx-Async", "1")
	}
	rsp, err := c.Do(r)
	if err != nil {
		return 0, nil, nil, err
	}
	defer rsp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(rsp.Body, 4<<20))
	return rsp.StatusCode, b, rsp.Cookies(), err
}

func waitGuestHTTP(ctx context.Context, address string) error {
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		code, b, _, err := guestHTTP(ctx, http.MethodGet, address, "/__health", "", "")
		if err == nil && code == 200 && len(b) > 0 {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("actual private panel health did not respond")
}

func guestLogin(ctx context.Context, address string) (string, error) {
	form := url.Values{"user": {"migration-fixture"}, "password": {"fixture-migration-not-real-password"}}
	code, b, cookies, err := guestHTTP(ctx, http.MethodPost, address, "/login", "", form.Encode())
	var result struct {
		OK bool `json:"ok"`
	}
	if err != nil || code != 200 || json.Unmarshal(b, &result) != nil || !result.OK {
		return "", fmt.Errorf("actual panel login failed (HTTP %d)", code)
	}
	for _, c := range cookies {
		if c.Name == "sid" && c.Value != "" {
			return "sid=" + c.Value, nil
		}
	}
	return "", errors.New("actual panel login missing sid")
}

type guestClient struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	Enabled   bool     `json:"enabled"`
	Protocols []string `json:"protocols"`
}

func guestClientState(ctx context.Context, address, cookie string) ([]guestClient, error) {
	code, b, _, err := guestHTTP(ctx, http.MethodGet, address, "/clients-state", cookie, "")
	var doc struct {
		Clients []guestClient `json:"clients"`
	}
	if err != nil || code != 200 || json.Unmarshal(b, &doc) != nil || len(doc.Clients) == 0 {
		return nil, fmt.Errorf("actual authenticated clients-state failed (HTTP %d)", code)
	}
	found := false
	for _, c := range doc.Clients {
		if c.ID == "0000000000000101" && c.Kind == "subscription" && c.Enabled {
			found = true
		}
	}
	if !found {
		return nil, errors.New("legacy subscription missing from authenticated response")
	}
	sort.Slice(doc.Clients, func(i, j int) bool { return doc.Clients[i].ID < doc.Clients[j].ID })
	return doc.Clients, nil
}

type guestStateFile struct {
	Body []byte
	Mode os.FileMode
}

const guestNodeHistory = "var/lib/onyx-panel/nodes-traffic.json"

// The legacy dashboard triggers a background node refresh even with no
// configured nodes. It records an empty point with the current Unix time.
func guestEmptyHistory(body []byte) ([]int64, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil || len(doc) != 1 {
		return nil, errors.New("invalid telemetry history document")
	}
	var points []map[string]json.RawMessage
	if err := json.Unmarshal(doc["points"], &points); err != nil || points == nil {
		return nil, errors.New("invalid telemetry points array")
	}
	times := make([]int64, 0, len(points))
	for _, p := range points {
		var stamp int64
		var nodes []json.RawMessage
		if len(p) != 2 || json.Unmarshal(p["time"], &stamp) != nil || stamp <= 0 ||
			json.Unmarshal(p["nodes"], &nodes) != nil || nodes == nil || len(nodes) != 0 ||
			(len(times) != 0 && stamp <= times[len(times)-1]) {
			return nil, errors.New("invalid or nonempty fixture telemetry point")
		}
		times = append(times, stamp)
	}
	return times, nil
}

func settleGuestHistory(t *testing.T, root string) guestStateFile {
	t.Helper()
	p := filepath.Join(root, guestNodeHistory)
	var previous []byte
	var stableSince time.Time
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		b, m, err := read(p, maxBinary)
		if err != nil || m.Perm() != 0600 {
			t.Fatalf("read fixture node telemetry: %v, mode %v", err, m)
		}
		points, err := guestEmptyHistory(b)
		if err != nil {
			t.Fatal(err)
		}
		if len(points) == 0 {
			continue
		}
		if !bytes.Equal(previous, b) {
			previous, stableSince = b, time.Now()
		} else if time.Since(stableSince) >= 500*time.Millisecond {
			return guestStateFile{b, m}
		}
	}
	t.Fatal("legacy background node telemetry did not settle before migration")
	return guestStateFile{}
}

func guestRollbackHistoryEqual(before, after guestStateFile, started, ended int64) error {
	if before.Mode != after.Mode {
		return errors.New("node telemetry mode changed")
	}
	if bytes.Equal(before.Body, after.Body) {
		return nil
	}
	old, err := guestEmptyHistory(before.Body)
	if err != nil {
		return err
	}
	current, err := guestEmptyHistory(after.Body)
	if err != nil {
		return err
	}
	if len(current) <= len(old) || !reflect.DeepEqual(old, current[:len(old)]) {
		return errors.New("node telemetry was rewritten or lost")
	}
	for _, stamp := range current[len(old):] {
		if stamp < started || stamp > ended {
			return errors.New("new node telemetry timestamp outside migration interval")
		}
	}
	return nil
}

func assertGuestRollbackFiles(t *testing.T, root string, state map[string]guestStateFile, started int64) {
	t.Helper()
	strict := make(map[string]guestStateFile, len(state)-1)
	for p, v := range state {
		if p != guestNodeHistory {
			strict[p] = v
		}
	}
	assertGuestFiles(t, root, strict)
	before, exists := state[guestNodeHistory]
	if !exists {
		t.Fatal("fixture telemetry snapshot missing")
	}
	b, m, err := read(filepath.Join(root, guestNodeHistory), maxBinary)
	if err != nil {
		t.Fatal(err)
	}
	if err := guestRollbackHistoryEqual(before, guestStateFile{b, m}, started, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, before.Body) {
		t.Log("rollback preserved all original empty node telemetry points and appended only recent empty samples")
	}
}

func captureGuestFiles(t *testing.T, root string) map[string]guestStateFile {
	t.Helper()
	paths := []string{"etc/onyx-panel/version", "etc/onyx-panel/primary-secret", "etc/onyx-panel/users.json", "etc/onyx-panel/xray-path", "etc/onyx-panel/mtproto-host", "var/lib/onyx-panel/data.json", "var/lib/onyx-panel/session.key", "var/lib/onyx-panel/api.key", "var/lib/onyx-panel/traffic.json", "var/lib/onyx-panel/metrics.json", "var/lib/onyx-panel/nodes-traffic.json", "var/lib/onyx-panel-update/status.json", "etc/tproxy-server/profiles.json", "etc/onyx-panel-xray/config.json", "opt/onyx-panel/panel.py", "usr/local/sbin/onyx-panelctl", "srv/tproxy-site/index.html", "etc/caddy/Caddyfile"}
	out := map[string]guestStateFile{}
	for _, p := range paths {
		b, m, err := read(filepath.Join(root, p), maxBinary)
		if errors.Is(err, os.ErrNotExist) && (p == "srv/tproxy-site/index.html" || p == "etc/caddy/Caddyfile") {
			continue
		}
		if err != nil {
			t.Fatalf("read fixture state %s: %v", p, err)
		}
		out[p] = guestStateFile{b, m}
	}
	return out
}
func assertGuestFiles(t *testing.T, root string, state map[string]guestStateFile) {
	t.Helper()
	for p, v := range state {
		b, m, err := read(filepath.Join(root, p), maxBinary)
		if err != nil || m != v.Mode || !bytes.Equal(b, v.Body) {
			t.Fatalf("fixture state or mode changed: %s", p)
		}
	}
}

// A fixture backup is private by construction: raw copies use mode 0600
// while their original modes are stored in the verified snapshot index.
// Prove both exact raw bytes/privacy and an actual restored tree's modes.
func assertGuestBackup(t *testing.T, ctx context.Context, backup string, state map[string]guestStateFile) {
	t.Helper()
	for p, v := range state {
		b, m, err := read(filepath.Join(backup, "state", p), maxBinary)
		if err != nil || m.Perm() != 0600 || !bytes.Equal(b, v.Body) {
			t.Fatalf("private raw backup differs: %s (read error %v, private mode %v, expected content match %v)", p, err, m, bytes.Equal(b, v.Body))
		}
	}
	restored := filepath.Join(t.TempDir(), "verified-backup")
	if err := update.RestoreLegacyFixture(ctx, backup, restored); err != nil {
		t.Fatalf("independent backup restoration: %v", err)
	}
	assertGuestFiles(t, restored, state)
	t.Log("private backup bytes match original; independent restore preserves every selected file mode")
}

// Fault injection occurs after actual Go health and real timer resume, to
// exercise journal finalizing + re-quiesce/rollback with a running service.
type fullGuestRunner struct {
	*SystemdRunner
	final func(context.Context, Candidate) error
}

func (r fullGuestRunner) CommitNativeMaintenance(ctx context.Context, m MaintenanceState) error {
	return r.RestoreMaintenance(ctx, m)
}
func (r fullGuestRunner) FinalHealth(ctx context.Context, c Candidate) error { return r.final(ctx, c) }

// Optional actual Xray traffic harness supplied by the independent guest lab.
// The only allowed inputs are synthetic fixture users and preverified core.
func startGuestTransit(t *testing.T, ctx context.Context, root, work string) func() {
	t.Helper()
	if os.Getenv("ONYX_GUEST_XRAY_FIXTURE_SCRIPT") == "" {
		t.Log("actual Xray data-plane helper not requested; sentinel PID only")
		return func() {}
	}
	script := guestEnvPath(t, "ONYX_GUEST_XRAY_FIXTURE_SCRIPT")
	xray := guestEnvPath(t, "ONYX_GUEST_XRAY_BINARY")
	state := filepath.Join(work, "transit-test")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(state, "helper.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", script, "--users", filepath.Join(root, "etc/onyx-panel/users.json"), "--xray", xray, "--state", state)
	cmd.Env = []string{"LANG=C", "PATH=/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE=1"}
	cmd.Stdout = log
	cmd.Stderr = log
	if err = cmd.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	finished := false
	stop := func() {
		if finished {
			return
		}
		finished = true
		if err := os.WriteFile(filepath.Join(state, "stop"), []byte("stop\n"), 0600); err != nil {
			t.Errorf("transit stop marker: %v", err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("actual transit helper failed: %v", err)
			}
		case <-time.After(60 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("actual transit helper did not stop")
		}
		_ = log.Close()
		if b, err := os.ReadFile(filepath.Join(state, "result")); err == nil {
			var r struct {
				Pass           bool `json:"pass"`
				SameConnection bool `json:"same_socks_connection"`
				Packets        int  `json:"packets"`
			}
			if json.Unmarshal(b, &r) != nil || !r.Pass || !r.SameConnection || r.Packets < 2 {
				t.Error("actual transit result did not prove same-connection continuity")
			}
		} else {
			t.Error("actual transit result missing")
		}
		if b, err := os.ReadFile(filepath.Join(state, "helper.log")); err == nil {
			if len(b) > 8192 {
				b = b[len(b)-8192:]
			}
			t.Logf("actual Xray transit fixture: %s", b)
		}
	}
	t.Cleanup(stop)
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		select {
		case err := <-done:
			finished = true
			_ = log.Close()
			t.Fatalf("actual transit helper exited early: %v", err)
		default:
		}
		if b, err := os.ReadFile(filepath.Join(state, "ready")); err == nil {
			var r struct {
				FirstEcho bool `json:"first_echo"`
			}
			if json.Unmarshal(b, &r) == nil && r.FirstEcho {
				return stop
			}
		}
	}
	t.Fatal("actual transit helper did not become ready")
	return stop
}

func TestGuestSystemdReleaseMigration(t *testing.T) {
	requireDisposableGuest(t)
	source := guestEnvPath(t, "ONYX_GUEST_LEGACY_SOURCE")
	wrapper := filepath.Join(source, "legacy_server.py")
	panel := guestEnvPath(t, "ONYX_GUEST_PANEL_BINARY")
	fontComponent := guestEnvPath(t, "ONYX_GUEST_DASHBOARD_FONT_COMPONENT")
	binary, err := os.ReadFile(panel)
	if err != nil || len(binary) == 0 {
		t.Fatal("real Go candidate missing")
	}
	for _, failFinal := range []bool{false, true} {
		name := "commit"
		if failFinal {
			name = "final-health-rollback"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			root, work, pkg := t.TempDir(), t.TempDir(), t.TempDir()
			for _, p := range []string{root, work, pkg} {
				if err := os.Chmod(p, 0700); err != nil {
					t.Fatal(err)
				}
			}
			mustGuestCmd(t, ctx, "/usr/bin/python3", filepath.Join(source, "seed_legacy.py"), root)
			// Preprovision exact existing dashboard assets in the disposable
			// fixture root before old service quiescing. They are separate
			// from the historical legacy backup and never changed by migration.
			fontState := map[string]guestStateFile{}
			fontDir := filepath.Join(root, strings.TrimPrefix(DashboardFontsPath, "/"))
			if err := os.MkdirAll(fontDir, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(fontDir, 0755); err != nil {
				t.Fatal(err)
			}
			for asset, digest := range dashboardFontPins() {
				b, err := os.ReadFile(filepath.Join(fontComponent, filepath.Base(asset)))
				if err != nil || hash(b) != digest {
					t.Fatal("exact approved fixture dashboard font component missing")
				}
				rel := filepath.Join(strings.TrimPrefix(DashboardFontsPath, "/"), filepath.Base(asset))
				if err = write(filepath.Join(root, rel), b, 0644); err != nil {
					t.Fatal(err)
				}
				fontState[rel] = guestStateFile{b, 0644}
			}
			assertGuestFiles(t, root, fontState)
			oldUnit, err := os.ReadFile(filepath.Join(root, unitRel))
			if err != nil {
				t.Fatal(err)
			}
			l, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := l.Addr().(*net.TCPAddr).Port
			_ = l.Close()
			g := newGuestSystemd(t, root, wrapper, port, oldUnit)
			g.initialize(t, ctx)
			if err := waitGuestHTTP(ctx, g.addr); err != nil {
				t.Fatal(err)
			}
			oldPID := g.pid(t, ctx, g.panelUnit)
			corePID := g.pid(t, ctx, g.sentinelUnit)
			g.assertTimers(t, ctx)
			cookie, err := guestLogin(ctx, g.addr)
			if err != nil {
				t.Fatal(err)
			}
			clients, err := guestClientState(ctx, g.addr, cookie)
			if err != nil {
				t.Fatal(err)
			}
			settled := settleGuestHistory(t, root)
			state := captureGuestFiles(t, root)
			if !reflect.DeepEqual(settled, state[guestNodeHistory]) {
				t.Fatal("node telemetry changed after settling")
			}
			started := time.Now().Unix()
			stopTransit := startGuestTransit(t, ctx, root, work)
			defer stopTransit()
			t.Logf("actual legacy Python login, %d client rows, systemd active, snapshot inputs captured", len(clients))
			if err := os.Mkdir(filepath.Join(pkg, "bin"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(pkg, "bin/onyx-panel"), binary, 0755); err != nil {
				t.Fatal(err)
			}
			rpub, rpriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			qpub, qpriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			release, err := update.Sign(update.Manifest{Format: 1, Version: "4.0.0-guest-fixture", Sequence: 1, Files: []update.Artifact{{Path: "bin/onyx-panel", SHA256: hash(binary), Size: int64(len(binary)), Mode: 0755, Service: "onyx-panel"}}}, rpriv)
			if err != nil {
				t.Fatal(err)
			}
			q, err := Sign(Manifest{Format: 1, Source: LegacyVersion, Target: "4.0.0-guest-fixture", Scope: ScopeFixture, BinarySHA256: hash(binary), Passed: RequiredQualifications()}, qpriv)
			if err != nil {
				t.Fatal(err)
			}
			var nextPID int
			var finalReached, finalFaultInjected bool
			validate := func(ctx context.Context, c Candidate) error {
				b, err := os.ReadFile(c.Binary)
				if err != nil || hash(b) != hash(binary) {
					return errors.New("staged actual Go binary mismatch")
				}
				b, err = os.ReadFile(c.Unit)
				if err != nil || !bytes.Equal(b, g.newUnit) {
					return errors.New("stage rendered release unit mismatch")
				}
				out, err := guestCmd(ctx, c.Binary, "--version")
				if err != nil || !strings.HasPrefix(strings.TrimSpace(string(out)), "4.0.0") {
					return errors.New("staged Go binary version did not run")
				}
				if pid, err := g.mainPID(ctx, g.panelUnit); err != nil || pid != oldPID {
					return errors.New("old Python stopped during stage")
				}
				return nil
			}
			health := func(ctx context.Context, c Candidate) error {
				if err := waitGuestHTTP(ctx, g.addr); err != nil {
					return err
				}
				got, err := guestClientState(ctx, g.addr, cookie)
				if err != nil {
					return err
				}
				if !reflect.DeepEqual(got, clients) {
					return errors.New("authenticated old client identity list changed")
				}
				pid, err := g.mainPID(ctx, g.panelUnit)
				if err != nil {
					return err
				}
				if c.Generation == "next" {
					if pid == oldPID {
						return errors.New("Go did not replace Python process")
					}
					nextPID = pid
					path, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
					if err != nil {
						return err
					}
					b, err := os.ReadFile(path)
					if err != nil || hash(b) != hash(binary) {
						return errors.New("actual systemd MainPID executable differs from candidate")
					}
				} else {
					b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
					if err != nil || !bytes.Contains(b, []byte(wrapper)) || pid == nextPID {
						return errors.New("actual Python process not restored")
					}
				}
				return nil
			}
			r, err := NewFixtureSystemdRunner(root, g, validate, health)
			if err != nil {
				t.Fatal(err)
			}
			full := fullGuestRunner{SystemdRunner: r, final: func(ctx context.Context, c Candidate) error {
				if err := g.checkTimers(ctx); err != nil {
					return err
				}
				if err := r.Health(ctx, c); err != nil {
					return err
				}
				finalReached = true
				t.Log("actual Go PID and legacy session/client identity continuity confirmed after real timer resume")
				if !failFinal {
					return nil
				}
				if err := os.WriteFile(filepath.Join(root, "etc/onyx-panel/users.json"), []byte(`{"users":[],"subscriptions":[]}`), 0600); err != nil {
					return err
				}
				if err := os.WriteFile(filepath.Join(root, "etc/onyx-panel/qa-candidate-only"), []byte("fault fixture"), 0600); err != nil {
					return err
				}
				finalFaultInjected = true
				t.Log("intentional final-health fault injected after candidate-only state change")
				return errors.New("intentional final-health rejection after candidate-only state change")
			}}
			e := ReleaseMigrationEngine{Root: root, WorkDir: work, ReleaseKey: rpub, QualificationKey: qpub, Runner: full}
			res, err := e.Apply(ctx, ReleaseMigrationRequest{Release: release, Qualification: q, Fetcher: update.DirectoryFetcher{Directory: pkg}})
			stopTransit()
			if failFinal {
				if err == nil || !res.RolledBack || res.Committed || !res.SnapshotVerified || !res.ReleaseImported || nextPID == 0 || !finalReached || !finalFaultInjected {
					t.Fatalf("actual rollback report: %+v %v", res, err)
				}
			} else {
				if err != nil || !res.Committed || res.RolledBack || !res.SnapshotVerified || !res.MaintenanceRestored || !res.ReleaseImported || nextPID == 0 || !finalReached || finalFaultInjected {
					t.Fatalf("actual commit report: %+v %v", res, err)
				}
			}
			if !res.Fixture {
				t.Fatal("guest test was not fixture scoped")
			}
			if failFinal {
				assertGuestRollbackFiles(t, root, state, started)
			} else {
				assertGuestFiles(t, root, state)
			}
			assertGuestBackup(t, ctx, filepath.Join(work, "backup"), state)
			assertGuestFiles(t, root, fontState)
			g.assertTimers(t, ctx)
			if g.pid(t, ctx, g.sentinelUnit) != corePID {
				t.Fatal("separate data-plane sentinel PID changed")
			}
			if failFinal {
				if b, err := os.ReadFile(filepath.Join(root, unitRel)); err != nil || !bytes.Equal(b, oldUnit) {
					t.Fatal("old unit not restored")
				}
				if _, err := os.Lstat(filepath.Join(root, "opt/onyx-next/current")); !os.IsNotExist(err) {
					t.Fatal("candidate pointer remained after rollback")
				}
				if _, err := os.Lstat(filepath.Join(root, "etc/onyx-panel/qa-candidate-only")); !os.IsNotExist(err) {
					t.Fatal("candidate-only state remained after rollback")
				}
				if pid := g.pid(t, ctx, g.panelUnit); pid == oldPID || pid == nextPID {
					t.Fatal("Python did not restart as new process")
				}
			} else {
				if b, err := os.ReadFile(filepath.Join(root, unitRel)); err != nil || !bytes.Equal(b, g.newUnit) {
					t.Fatal("new unit not retained")
				}
				if p, err := os.Readlink(filepath.Join(root, "opt/onyx-next/current")); err != nil || p != "releases/"+res.ReleaseID {
					t.Fatal("signed release pointer mismatch")
				}
				if g.pid(t, ctx, g.panelUnit) != nextPID {
					t.Fatal("committed Go process changed unexpectedly")
				}
			}
			if err := e.Recover(ctx); err != nil {
				t.Fatalf("terminal recovery idempotence: %v", err)
			}
			assertGuestFiles(t, root, fontState)
			if _, err := guestLogin(ctx, g.addr); err != nil {
				t.Fatalf("same password not usable after transition: %v", err)
			}
			t.Logf("guest %s PASS: actual Python/Go systemd transition, old session/login, %d selected files preserved including exact backup, only rollback empty telemetry append permitted, timers restored, separate process untouched, two preprovisioned fonts preserved; production gate remains false", name, len(state))
		})
	}
}
