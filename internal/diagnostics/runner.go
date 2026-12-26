// Package diagnostics provides read-only, bounded host checks. All process
// execution goes through a closed command inventory; callers inject a Runner.
package diagnostics

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Unit string

const (
	Panel    Unit = "panel"
	Xray     Unit = "xray"
	Relay    Unit = "relay"
	MTProxy  Unit = "mtproxy"
	Caddy    Unit = "caddy"
	AWG      Unit = "awg"
	OpenFlux Unit = "openflux"
	Metrics  Unit = "metrics"
)

func unitName(u Unit) (string, bool) {
	m := map[Unit]string{Panel: "onyx-panel.service", Xray: "onyx-panel-xray.service", Relay: "tproxy-server.service", MTProxy: "mtproxy.service", Caddy: "caddy.service", AWG: "onyx-panel-awg@*.service", OpenFlux: "onyx-panel-openflux*.service", Metrics: "onyx-panel-metrics.service"}
	v, ok := m[u]
	return v, ok
}

type Kind int

const (
	ServiceActive Kind = iota + 1
	XrayValidate
	FirewallTable
	LogsFollow
)

type Command struct {
	Kind Kind
	Unit Unit
}
type Plan struct {
	Binary    string
	Args      []string
	Timeout   time.Duration
	MaxOutput int
}

func (c Command) Plan() (Plan, error) {
	switch c.Kind {
	case ServiceActive:
		unit, ok := unitName(c.Unit)
		if !ok || strings.Contains(unit, "*") {
			return Plan{}, errors.New("invalid service")
		}
		return Plan{"systemctl", []string{"is-active", "--quiet", unit}, 10 * time.Second, 4096}, nil
	case XrayValidate:
		if c.Unit != "" {
			return Plan{}, errors.New("unexpected unit")
		}
		return Plan{"/opt/onyx-panel/xray/xray", []string{"run", "-test", "-c", "/etc/onyx-panel-xray/config.json"}, 20 * time.Second, 1 << 20}, nil
	case FirewallTable:
		if c.Unit != "" {
			return Plan{}, errors.New("unexpected unit")
		}
		return Plan{"nft", []string{"list", "table", "inet", "onyx_panel"}, 10 * time.Second, 4 << 20}, nil
	case LogsFollow:
		unit, ok := unitName(c.Unit)
		if !ok {
			return Plan{}, errors.New("unknown log unit")
		}
		return Plan{"journalctl", []string{"-n", "250", "-f", "-o", "cat", "--no-pager", "-u", unit}, 15 * time.Minute, 16384}, nil
	default:
		return Plan{}, errors.New("unknown diagnostic")
	}
}

type Result struct {
	Stdout, Stderr string
	ExitCode       int
}
type Runner interface {
	Run(context.Context, Command) (Result, error)
	Stream(context.Context, Command, func(string) error) error
}
type ExecRunner struct{}

func trustedBinary(name string) (string, error) {
	if filepath.IsAbs(name) {
		if name == "/opt/onyx-panel/xray/xray" {
			return name, nil
		}
		return "", errors.New("unapproved binary")
	}
	for _, dir := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"} {
		p := filepath.Join(dir, name)
		st, e := os.Stat(p)
		if e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			return p, nil
		}
	}
	return "", errors.New("diagnostic binary unavailable")
}
func command(ctx context.Context, p Plan) (*exec.Cmd, error) {
	bin, e := trustedBinary(p.Binary)
	if e != nil {
		return nil, e
	}
	c := exec.CommandContext(ctx, bin, p.Args...)
	c.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=cat", "SYSTEMD_COLORS=0"}
	c.WaitDelay = 2 * time.Second
	return c, nil
}

type cappedWriter struct {
	mu       sync.Mutex
	b        strings.Builder
	max      int
	overflow bool
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := w.max - w.b.Len()
	if n < len(p) {
		w.overflow = true
		if n > 0 {
			w.b.Write(p[:n])
		}
	} else {
		w.b.Write(p)
	}
	return len(p), nil
}
func (ExecRunner) Run(ctx context.Context, c Command) (Result, error) {
	p, e := c.Plan()
	if e != nil {
		return Result{}, e
	}
	if c.Kind == LogsFollow {
		return Result{}, errors.New("stream required")
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	cmd, e := command(ctx, p)
	if e != nil {
		return Result{}, e
	}
	stdout, stderr := &cappedWriter{max: p.MaxOutput}, &cappedWriter{max: p.MaxOutput}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	e = cmd.Run()
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	if stdout.overflow || stderr.overflow {
		return Result{}, errors.New("diagnostic output exceeds limit")
	}
	r := Result{Stdout: stdout.b.String(), Stderr: stderr.b.String()}
	if e != nil {
		var exit *exec.ExitError
		if errors.As(e, &exit) {
			r.ExitCode = exit.ExitCode()
			return r, nil
		}
		return Result{}, e
	}
	return r, nil
}
func (ExecRunner) Stream(ctx context.Context, c Command, emit func(string) error) error {
	p, e := c.Plan()
	if e != nil {
		return e
	}
	if c.Kind != LogsFollow || emit == nil {
		return errors.New("invalid stream request")
	}
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	cmd, e := command(ctx, p)
	if e != nil {
		return e
	}
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		return e
	}
	cmd.Stderr = io.Discard
	if e = cmd.Start(); e != nil {
		return e
	}
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 4096), p.MaxOutput)
	for scanner.Scan() {
		if e = emit(scanner.Text()); e != nil {
			cancel()
			break
		}
	}
	if e == nil {
		e = scanner.Err()
	}
	if e != nil {
		cancel()
	}
	we := cmd.Wait()
	if e != nil {
		return e
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if we != nil {
		return fmt.Errorf("journal reader exited: %w", we)
	}
	return nil
}
