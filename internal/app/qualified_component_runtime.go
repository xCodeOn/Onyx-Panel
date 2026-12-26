package app

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
)

func componentUnitListArgs(id string) []string {
	var pattern string
	switch id {
	case "openflux":
		pattern = "onyx-panel-openflux*.service"
	case "awg":
		pattern = "onyx-panel-awg@*.service"
	default:
		return nil
	}
	return []string{"list-units", "--all", "--type=service", "--no-legend", "--plain", "--no-pager", pattern}
}
func qualifiedComponentInventory(commands platform.CommandExecutor) func(context.Context, components.Spec) ([]string, error) {
	return func(ctx context.Context, spec components.Spec) ([]string, error) {
		id, e := componentBySpec(spec)
		if e != nil {
			return nil, e
		}
		args := componentUnitListArgs(id)
		if args == nil || commands == nil {
			return nil, errors.New("component dynamic unit inventory unavailable")
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		res, e := commands.Run(ctx, platform.Command{Executable: platform.Systemctl, Args: args})
		if e != nil || res.Code != 0 || len(res.Stdout) > 64<<10 {
			return nil, errors.New("component unit inventory failed")
		}
		units := []string{}
		seen := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
			if line == "" {
				continue
			}
			f := strings.Fields(line)
			if len(f) < 4 || !componentUnitAllowed(id, f[0]) || seen[f[0]] || f[1] != "loaded" || (f[2] != "active" && f[2] != "inactive") {
				return nil, errors.New("component unit inventory ambiguous or unhealthy")
			}
			seen[f[0]] = true
			units = append(units, f[0])
		}
		return units, nil
	}
}

// ValidateQualifiedComponentBinary runs only a locally Ed25519-verified,
// exact candidate in a private executable staging directory. Production
// qualification is checked before any file or process access.
func (c *NativeComponentController) ValidateQualifiedComponentBinary(ctx context.Context, spec components.Spec, path string) error {
	if !migrate.ProductionAllowed() {
		return migrate.ErrProductionLocked
	}
	if c.Root != "/" || c.guard() != nil {
		return errors.New("qualified component binary validator unavailable")
	}
	id, e := componentBySpec(spec)
	if e != nil {
		return e
	}
	root := c.path(componentPackages)
	rel, e := filepath.Rel(root, path)
	parts := strings.Split(rel, string(filepath.Separator))
	if e != nil || len(parts) != 3 || parts[0] != id || parts[2] != "binary" || !validComponentTag(parts[1]) {
		return errors.New("component candidate path outside verified catalog")
	}
	p, e := c.packageAt(ctx, id, parts[1])
	if e != nil || p.Binary != path {
		return errors.New("component candidate signature not confirmed")
	}
	if e = c.secureDir(c.path(componentDir), true); e != nil {
		return e
	}
	temp, e := os.MkdirTemp(c.path(componentDir), ".probe-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(temp)
	exe := filepath.Join(temp, "candidate")
	if e = c.copyComponent(ctx, path, exe, p.Manifest.SHA256, 0700, 0, 0); e != nil {
		return e
	}
	var args []string
	max := 10 * time.Second
	accepted := map[int]bool{0: true}
	switch id {
	case "xray":
		cfg, _, e := c.openFile("/etc/onyx-panel-xray/config.json", 64<<20, false)
		if e != nil {
			return errors.New("Xray current configuration unavailable")
		}
		cfg.Close()
		args = []string{"run", "-test", "-config", "/etc/onyx-panel-xray/config.json"}
		max = 30 * time.Second
	case "openflux":
		args = []string{"--help"}
		accepted[1] = true
		accepted[2] = true
	case "awg":
		args = []string{"--version"}
		accepted[1] = true
	case "mtproto":
		args = []string{"--help"}
		accepted[1] = true
		accepted[2] = true
	default:
		return errors.New("component candidate validator unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Dir = temp
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LANG=C", "LC_ALL=C", "HOME=" + temp, "XRAY_LOCATION_ASSET=/opt/onyx-panel/xray"}
	cmd.WaitDelay = 2 * time.Second
	// No candidate output or private current configuration is logged.
	e = cmd.Run()
	if ctx.Err() != nil {
		return errors.New("component candidate validation timed out")
	}
	if e == nil {
		return nil
	}
	var exit *exec.ExitError
	if errors.As(e, &exit) && accepted[exit.ExitCode()] {
		return nil
	}
	return errors.New("component candidate compatibility check failed")
}
