package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// guestController is a deliberately test-only systemd adapter. It owns just
// one transient unit in a disposable, offline QEMU guest; it does not use or
// qualify the production controller or change an actual Onyx installation.
type guestController struct {
	root, state, unit, listen string
	started                   bool
	lastPID                   int
}

func (g *guestController) check(dir string, services []string) error {
	if len(services) != 1 || services[0] != "onyx-panel" || !strings.HasPrefix(dir, filepath.Join(g.root, "releases")+string(os.PathSeparator)) {
		return errors.New("non-lab service or release")
	}
	return nil
}
func (g *guestController) Validate(_ context.Context, dir string, services []string) error {
	if err := g.check(dir, services); err != nil {
		return err
	}
	s, e := os.Stat(filepath.Join(dir, "bin/onyx-panel"))
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0111 == 0 {
		return errors.New("lab executable missing")
	}
	return nil
}
func guestCommand(ctx context.Context, executable string, args ...string) error {
	out, e := exec.CommandContext(ctx, executable, args...).CombinedOutput()
	if e != nil {
		return fmt.Errorf("%s: %w (%s)", executable, e, strings.TrimSpace(string(out)))
	}
	return nil
}
func (g *guestController) Activate(ctx context.Context, dir string, services []string) error {
	if err := g.check(dir, services); err != nil {
		return err
	}
	if !g.started {
		if err := guestCommand(ctx, "systemd-run", "--quiet", "--unit", g.unit, "--property=Type=exec", "--property=Restart=no", "--property=StartLimitIntervalSec=0", filepath.Join(g.root, "current/bin/onyx-panel"), "--root", g.state, "--listen", g.listen, "--panel-path", "/panel-test"); err != nil {
			return err
		}
		g.started = true
		return nil
	}
	return guestCommand(ctx, "systemctl", "restart", g.unit)
}
func (g *guestController) Health(ctx context.Context, dir string, services []string) error {
	if err := g.check(dir, services); err != nil {
		return err
	}
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	until := time.Now().Add(8 * time.Second)
	for time.Now().Before(until) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r, e := client.Get("http://" + g.listen + "/panel-test/login")
		if e == nil {
			b, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
			r.Body.Close()
			if r.StatusCode == 200 && strings.Contains(string(b), `id="loginForm"`) && strings.Contains(string(b), `name="password"`) && guestCommand(ctx, "systemctl", "is-active", "--quiet", g.unit) == nil {
				raw, er := exec.CommandContext(ctx, "systemctl", "show", g.unit, "-p", "MainPID", "--value").Output()
				pid, parse := strconv.Atoi(strings.TrimSpace(string(raw)))
				if er == nil && parse == nil && pid > 1 {
					exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
					if err == nil && exe == filepath.Join(dir, "bin/onyx-panel") {
						g.lastPID = pid
						return nil
					}
				}
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("real HTTP/systemd health failed")
}
func (g *guestController) Deactivate(ctx context.Context, services []string) error {
	if len(services) != 1 || services[0] != "onyx-panel" {
		return errors.New("non-lab service")
	}
	return guestCommand(ctx, "systemctl", "stop", g.unit)
}

// Run only with explicit opt-in inside the offline disposable QEMU guest.
// A signed bad executable is intentionally staged to induce real service
// failure. The update engine must recover the previous signed binary and
// health endpoint automatically, not simply leave the old symlink untouched.
func TestRealSystemdGuestUpdateRollback(t *testing.T) {
	if os.Getenv("ONYX_SYSTEMD_GUEST_QA") != "1" {
		t.Skip("requires offline disposable QEMU guest")
	}
	comm, e := os.ReadFile("/proc/1/comm")
	v, ve := exec.Command("systemd-detect-virt").Output()
	if e != nil || ve != nil || strings.TrimSpace(string(comm)) != "systemd" || strings.TrimSpace(string(v)) != "qemu" || os.Geteuid() != 0 {
		t.Fatal("not a root QEMU systemd guest")
	}
	ifaces, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	for _, it := range ifaces {
		if it.Flags&net.FlagLoopback == 0 {
			t.Fatal("non-loopback guest network present")
		}
	}
	panel := os.Getenv("ONYX_GUEST_NATIVE_PANEL")
	if !filepath.IsAbs(panel) {
		t.Fatal("independently verified panel binary path required")
	}
	body, e := os.ReadFile(panel)
	if e != nil || len(body) < 1<<20 {
		t.Fatal("native panel unavailable", e)
	}
	if want := os.Getenv("ONYX_GUEST_NATIVE_PANEL_SHA256"); want != "" {
		h := sha256.Sum256(body)
		if hex.EncodeToString(h[:]) != want {
			t.Fatal("native panel digest mismatch")
		}
	}
	base := t.TempDir()
	state := filepath.Join(base, "state")
	root := filepath.Join(base, "updates")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, panel, "--root", state, "--init-local")
	c.Stdin = strings.NewReader("synthetic-guest-qa-password\n")
	if out, e := c.CombinedOutput(); e != nil {
		t.Fatalf("init: %v %s", e, out)
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	listen := l.Addr().String()
	l.Close()
	g := &guestController{root: root, state: state, unit: "onyx-guest-update-" + filepath.Base(filepath.Dir(base)) + ".service", listen: listen}
	defer func() {
		x, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if g.started {
			_ = guestCommand(x, "systemctl", "stop", g.unit)
		}
	}()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	f := &memoryFetch{files: map[string][]byte{"bin/onyx-panel": body}}
	engine := Engine{Root: root, PublicKey: pub, Fetcher: f, Controller: g}
	old := signed(t, key, "4.0.0-lab", 1, artifact("bin/onyx-panel", string(body), "onyx-panel"))
	p, e := engine.Apply(ctx, old)
	if e != nil {
		t.Fatal(e)
	}
	pid1 := g.lastPID
	t.Log("actual native binary systemd activation and HTTP health passed")
	f.files["docs/lab-note"] = []byte("update 2")
	v2 := signed(t, key, "4.0.1-lab", 2, artifact("bin/onyx-panel", string(body), "onyx-panel"), artifact("docs/lab-note", "update 2", "onyx-panel"))
	p, e = engine.Apply(ctx, v2)
	if e != nil {
		t.Fatal(e)
	}
	id := p.ReleaseID
	pid2 := g.lastPID
	if pid1 == pid2 || pid2 <= 1 {
		t.Fatal("service PID not replaced by update")
	}
	t.Log("actual systemd restart after signed changed-only release passed")
	bad := "#\u0021/bin/sh\nexit 42\n"
	f.files["bin/onyx-panel"] = []byte(bad)
	v3 := signed(t, key, "4.0.2-lab", 3, artifact("bin/onyx-panel", bad, "onyx-panel"), artifact("docs/lab-note", "update 2", "onyx-panel"))
	if _, e = engine.Apply(ctx, v3); e == nil {
		t.Fatal("deliberately failing service accepted")
	}
	if !strings.Contains(e.Error(), "previous release restored") {
		t.Fatal("rollback failed", e)
	}
	current, ok, e := engine.Current()
	if e != nil || !ok || current.Version != "4.0.1-lab" {
		t.Fatal(current.Version, e)
	}
	if e = g.Health(ctx, engine.dir(id), []string{"onyx-panel"}); e != nil {
		t.Fatal("previous real service not healthy", e)
	}
	if g.lastPID == pid2 || g.lastPID <= 1 {
		t.Fatal("previous binary was not restarted during rollback")
	}
	t.Log("real signed release rollback restored active 4.0.1-lab binary and HTTP health")
}
