//go:build linux

package platform

import (
	"context"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const unboundCheckconf = "/usr/sbin/unbound-checkconf"
const unboundMainConf = "/etc/unbound/unbound.conf"
const unboundService = "unbound.service"

// LinuxUnboundExecutor is explicitly enabled by qualified user runtime. It
// accepts only typed Unbound operations and never runs caller-supplied shell.
type LinuxUnboundExecutor struct {
	AllowHost bool
	TempDir   string
	Permit    *migrate.RuntimePermit
}

func (e LinuxUnboundExecutor) fragmentOK(path string) bool {
	if !filepath.IsAbs(e.TempDir) || filepath.Clean(e.TempDir) != e.TempDir || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) != "fragment.conf" {
		return false
	}
	parent := filepath.Dir(path)
	if filepath.Dir(parent) != e.TempDir || !strings.HasPrefix(filepath.Base(parent), "onyx-unbound-") {
		return false
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path {
		return false
	}
	dir, err := os.Lstat(parent)
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return false
	}
	if stat, ok := dir.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Geteuid()) {
		return false
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() <= 0 || st.Size() > 16<<20 {
		return false
	}
	if stat, ok := st.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	_, err = ValidateAdblockFragment(raw)
	return err == nil
}
func (e LinuxUnboundExecutor) RunUnbound(ctx context.Context, c UnboundCommand) (bool, error) {
	if _, ok := e.Permit.ReceiptIdentity(); !ok {
		return false, errors.New("production Unbound permit unavailable")
	}
	if !e.AllowHost || os.Geteuid() != 0 {
		return false, errors.New("Unbound host operation not authorized")
	}
	var exe string
	var args []string
	if c.Operation != UnboundValidateFragment && c.Fragment != "" {
		return false, errors.New("unexpected Unbound path")
	}
	switch c.Operation {
	case UnboundValidateFragment:
		if !e.fragmentOK(c.Fragment) {
			return false, errors.New("unsafe Unbound fragment")
		}
		exe = unboundCheckconf
		args = []string{c.Fragment}
	case UnboundValidateInstalled:
		exe = unboundCheckconf
		args = []string{unboundMainConf}
	case UnboundIsActive:
		exe = "/usr/bin/systemctl"
		args = []string{"is-active", "--quiet", unboundService}
	case UnboundReload:
		exe = "/usr/bin/systemctl"
		args = []string{"reload", unboundService}
	case UnboundRestart:
		exe = "/usr/bin/systemctl"
		args = []string{"restart", unboundService}
	case UnboundStop:
		exe = "/usr/bin/systemctl"
		args = []string{"stop", unboundService}
	default:
		return false, errors.New("unknown Unbound operation")
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=cat", "SYSTEMD_COLORS=0"}
	cmd.Dir = "/"
	// No service journal or arbitrary config diagnostic (which can include
	// private domain lists) is sent back to HTTP.
	err := cmd.Run()
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			// Distinguish inactive/unknown unit from an inaccessible or
			// malfunctioning systemd manager. Unknown state cannot safely
			// authorize skipping a runtime reload.
			if c.Operation == UnboundIsActive && exit.ExitCode() != 3 && exit.ExitCode() != 4 {
				return false, errors.New("Unbound unit status unavailable")
			}
			return false, nil
		}
		return false, errors.New("Unbound command failed")
	}
	return true, nil
}

// NewRuntimeUnbound without a signed permit is intentionally unavailable.
func NewRuntimeUnbound(tempDir string, allowHost bool) (UnboundRuntime, error) {
	return NewQualifiedUnbound(tempDir, allowHost, nil)
}
func NewQualifiedUnbound(tempDir string, allowHost bool, permit *migrate.RuntimePermit) (UnboundRuntime, error) {
	if _, ok := permit.ReceiptIdentity(); !ok {
		return UnboundRuntime{}, errors.New("production Unbound permit unavailable")
	}
	if !allowHost || os.Geteuid() != 0 || !filepath.IsAbs(tempDir) || filepath.Clean(tempDir) != tempDir {
		return UnboundRuntime{}, errors.New("Unbound runtime not authorized")
	}
	return UnboundRuntime{Commands: LinuxUnboundExecutor{AllowHost: true, TempDir: tempDir, Permit: permit}, Probe: LoopbackUnboundProbe, TempDir: tempDir}, nil
}
