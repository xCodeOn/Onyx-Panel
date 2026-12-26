// Package platform implements typed Linux deployment runtime operations.
// No host effect occurs without explicitly constructing an executor/adapter.
package platform

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

const (
	Systemctl      = "/usr/bin/systemctl"
	Xray           = "/opt/onyx-panel/xray/xray"
	SS             = "/usr/bin/ss"
	IP             = "/usr/sbin/ip"
	AWG            = "/usr/local/bin/awg"
	SingBox        = "/opt/onyx-next/cores/sing-box"
	Caddy          = migrate.CaddyCorePath
	SystemdAnalyze = "/usr/bin/systemd-analyze"
	outputMax      = 64 << 10
)

type Command struct {
	Executable string
	Args       []string
}
type Result struct {
	Code   int
	Stdout string
}
type CommandExecutor interface {
	Run(context.Context, Command) (Result, error)
}

var directRE = regexp.MustCompile("^onyx-user-[a-f0-9]{16}\\.service$")
var openFluxUnitRE = regexp.MustCompile("^onyx-panel-openflux(?:-[a-f0-9]{16})?\\.service$")
var awgUnitRE = regexp.MustCompile("^onyx-panel-awg@[a-f0-9]{16}\\.service$")
var ifaceRE = regexp.MustCompile("^wa[a-f0-9]{11}$")
var genericIfaceRE = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,15}$")

func unitOK(s string) bool {
	return directRE.MatchString(s) || awgUnitRE.MatchString(s) || s == host.XrayUnit || s == host.RelayUnit || s == host.TUICUnit || openFluxUnitRE.MatchString(s)
}
func directOrAWG(s string) bool { return directRE.MatchString(s) || awgUnitRE.MatchString(s) }
func equal(a, b []string) bool {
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
func cleanRoot(root string) bool {
	return root != "" && filepath.IsAbs(root) && filepath.Clean(root) == root
}
func stageDir(root string) string { return filepath.Join(host.TransactionStateDir(root), "deployment") }
func stagePath(root, path string, jsonSuffix bool) bool {
	if !cleanRoot(root) || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) != stageDir(root) {
		return false
	}
	base := filepath.Base(path)
	if jsonSuffix {
		return strings.HasPrefix(base, ".xray-") && strings.HasSuffix(base, ".json")
	}
	return regexp.MustCompile("^[0-9]{2,3}\\.new$").MatchString(base)
}
func allowed(root string, c Command) bool {
	a := c.Args
	switch c.Executable {
	case Systemctl:
		for _, unit := range []string{"onyx-panel-sync-tls.timer", "refresh-mtproxy-config.timer", migrate.NativeSystemJobTimerName, "onyx-panel-sync-tls.service", "refresh-mtproxy-config.service", migrate.NativeSystemJobUnitName} {
			if equal(a, []string{"show", "--property=LoadState", "--property=ActiveState", "--property=UnitFileState", unit}) {
				return true
			}
			if strings.HasSuffix(unit, ".timer") && (equal(a, []string{"stop", unit}) || equal(a, []string{"start", unit})) {
				return true
			}
		}
		if equal(a, []string{"show", "--property=LoadState", "--property=ActiveState", "--property=UnitFileState", "--property=FragmentPath", "--property=NeedDaemonReload", "--property=DropInPaths", migrate.NativeRestoreJobTimerName}) || equal(a, []string{"show", "--property=LoadState", "--property=UnitFileState", "--property=FragmentPath", "--property=NeedDaemonReload", "--property=DropInPaths", "--property=ExecStart", migrate.NativeRestoreJobUnitName}) {
			return true
		}
		if equal(a, []string{"list-units", "--all", "--type=service", "--no-legend", "--plain", "--no-pager", "onyx-panel-openflux*.service"}) || equal(a, []string{"list-units", "--all", "--type=service", "--no-legend", "--plain", "--no-pager", "onyx-panel-awg@*.service"}) {
			return true
		}
		if equal(a, []string{"show", "--property=MainPID", "--property=ActiveState", PanelService}) || equal(a, []string{"show", "--property=MainPID", "--property=ActiveState", host.XrayUnit}) {
			return true
		}
		if equal(a, []string{"show", "--property=LoadState", "--property=ActiveState", "--property=UnitFileState", "--property=FragmentPath", "--property=NeedDaemonReload", "--property=DropInPaths", migrate.NativeSystemJobTimerName}) || equal(a, []string{"show", "--property=LoadState", "--property=UnitFileState", "--property=FragmentPath", "--property=NeedDaemonReload", "--property=DropInPaths", "--property=ExecStart", migrate.NativeSystemJobUnitName}) {
			return true
		}
		if equal(a, []string{"start", "--no-block", migrate.NativeComponentUnitName}) || equal(a, []string{"show", "--all", "--property=LoadState", "--property=ActiveState", "--property=UnitFileState", "--property=FragmentPath", "--property=NeedDaemonReload", "--property=DropInPaths", "--property=ExecStart", "--property=Job", migrate.NativeComponentUnitName}) || equal(a, []string{"start", "--no-block", migrate.NativeUpdateUnitName}) ||
			equal(a, []string{"show", "--all", "--property=LoadState", "--property=ActiveState", "--property=UnitFileState", "--property=FragmentPath", "--property=NeedDaemonReload", "--property=DropInPaths", "--property=ExecStart", "--property=Job", migrate.NativeUpdateUnitName}) {
			return true
		}
		if equal(a, []string{"reload", CaddyService}) {
			return true
		}
		if equal(a, []string{"daemon-reload"}) {
			return true
		}
		if len(a) == 2 && systemJobUnit(a[1]) && (a[0] == "restart" || a[0] == "stop" || a[0] == "start") {
			return true
		}
		if len(a) == 2 && unitOK(a[1]) {
			switch a[0] {
			case "start", "stop", "restart", "enable", "disable":
				return true
			}
		}
		if len(a) == 3 && a[0] == "disable" && a[1] == "--now" && unitOK(a[2]) {
			return true
		}
		if len(a) == 3 && a[0] == "is-active" && a[1] == "--quiet" && (unitOK(a[2]) || systemJobUnit(a[2])) {
			return true
		}
		if len(a) == 4 && a[0] == "show" && a[1] == "--property=InvocationID" && a[2] == "--property=ActiveState" && (unitOK(a[3]) || systemJobUnit(a[3])) {
			return true
		}
		if len(a) == 5 && a[0] == "show" && a[1] == "--property=LoadState" && a[2] == "--property=ActiveState" && a[3] == "--property=UnitFileState" && (unitOK(a[4]) || systemJobUnit(a[4])) {
			return true
		}
	case SystemdAnalyze:
		return len(a) == 2 && a[0] == "verify" && fluxUnitStagePath(root, a[1])
	case Caddy:
		return len(a) == 5 && a[0] == "validate" && a[1] == "--config" && systemCaddyStage(root, a[2]) && a[3] == "--adapter" && a[4] == "caddyfile"
	case SingBox:
		return equal(a, []string{"version"}) || len(a) == 3 && a[0] == "check" && a[1] == "-c" && tuicStagePath(root, a[2])
	case Xray:
		return equal(a, []string{"api", "statsquery", "--server=127.0.0.1:10085"}) || len(a) == 4 && a[0] == "run" && a[1] == "-test" && a[2] == "-config" && stagePath(root, a[3], true)
	case SS:
		if len(a) == 3 && a[0] == "-H" && a[1] == "-ltn" && strings.HasPrefix(a[2], "sport = :") {
			n, e := strconv.Atoi(strings.TrimPrefix(a[2], "sport = :"))
			return e == nil && n > 0 && n <= 65535
		}
	case AWG:
		return equal(a, []string{"show", "all", "dump"}) || len(a) == 3 && a[0] == "show" && ifaceRE.MatchString(a[1]) && a[2] == "public-key"
	case UFW:
		return allowedUFW(a)
	case NFT:
		return equal(a, []string{"-j", "list", "table", "inet", "onyx_panel"}) || allowedNFT(a)
	case IP:
		return len(a) == 5 && equal(a[:4], []string{"-o", "link", "show", "dev"}) && ifaceRE.MatchString(a[4])
	}
	return false
}

// LinuxExecutor is available only through explicit injection. It will never
// run a shell, resolve a binary from PATH, inherit secret environment variables,
// or return child diagnostics in an error. Tests use fake executors instead.
type LinuxExecutor struct {
	Root           string
	AllowHost      bool
	TUICCoreSHA256 string
	XrayCoreSHA256 string
	XrayDigest     func() (string, error) // trusted signed installed-component proof resolver; nil for pinned maintenance worker
	Permit         *migrate.RuntimePermit
}
type cappedWriter struct {
	data     []byte
	overflow bool
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	n := len(p)
	remaining := outputMax - len(w.data)
	if len(p) > remaining {
		w.overflow = true
		p = p[:remaining]
	}
	w.data = append(w.data, p...)
	return n, nil
}

// runtimePermitAllowed deliberately excludes migration/recovery operation
// permits from ordinary panel and helper runtime commands. A trial requires
// exact durable installed-run authorization; production requires its receipt.
func runtimePermitAllowed(p *migrate.RuntimePermit) bool {
	if _, ok := p.AuthorityIdentity(); !ok || !migrate.LiveExecutionAllowed() {
		return false
	}
	return !p.OperatorTrial() || p.OperatorInstalledRuntime()
}

// Operator mode preserves ordinary typed existing-core commands, but must
// not launch independent component replacement or restore/system workers.
// A separately authorized panel update coordinator owns its own target proof.
func operatorCommandAllowed(trial bool, c Command) bool {
	if !trial || c.Executable != Systemctl {
		return true
	}
	for _, a := range c.Args {
		if a == migrate.NativeComponentUnitName || a == migrate.NativeRestoreJobUnitName || a == migrate.NativeRestoreJobTimerName || a == migrate.NativeSystemJobUnitName || a == migrate.NativeSystemJobTimerName || a == PanelService {
			// Read-only systemd inspection remains safe and required for readiness.
			return len(c.Args) > 0 && (c.Args[0] == "show" || c.Args[0] == "is-active")
		}
	}
	return true
}
func (e LinuxExecutor) Run(ctx context.Context, c Command) (Result, error) {
	if !runtimePermitAllowed(e.Permit) {
		return Result{}, errors.New("production runtime permit unavailable")
	}
	if e.Root != "/" || !e.AllowHost || os.Geteuid() != 0 || !allowed(e.Root, c) || !operatorCommandAllowed(e.Permit.OperatorTrial(), c) {
		return Result{}, errors.New("command not allowed")
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if c.Executable == SingBox {
		if err := verifyTUICBinary(e.Root, e.TUICCoreSHA256); err != nil {
			return Result{}, err
		}
	}
	executable := c.Executable
	var binary *os.File
	if c.Executable == Xray {
		var err error
		digest := e.XrayCoreSHA256
		if e.XrayDigest != nil {
			digest, err = e.XrayDigest()
			if err != nil {
				return Result{}, errors.New("qualified Xray digest refresh unavailable")
			}
		}
		binary, err = openVerifiedXrayCore(digest)
		if err != nil {
			return Result{}, err
		}
		defer binary.Close()
		executable = "/proc/self/fd/3"
	}
	if c.Executable == Caddy {
		var err error
		binary, err = migrate.OpenPinnedCaddyCore(e.Permit)
		if err != nil {
			return Result{}, err
		}
		defer binary.Close()
		executable = "/proc/self/fd/3"
	}
	cmd := exec.CommandContext(ctx, executable, c.Args...)
	if binary != nil {
		cmd.Args[0] = c.Executable
		cmd.ExtraFiles = []*os.File{binary}
	}
	var caddyCleanup func() error
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"PATH=/usr/bin:/usr/sbin:/bin:/sbin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=cat", "SYSTEMD_COLORS=0"}
	if c.Executable == Xray {
		cmd.Env = append(cmd.Env, "XRAY_LOCATION_ASSET="+filepath.Dir(Xray))
	}
	if c.Executable == Caddy {
		env, cleanup, err := migrate.NewCaddyValidationEnvironment(e.Permit)
		if err != nil {
			return Result{}, err
		}
		caddyCleanup = cleanup
		cmd.Env = append(cmd.Env, env...)
	}
	cmd.Dir = "/"
	var out, stderr cappedWriter
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err := cmd.Run()
	if caddyCleanup != nil {
		if cleanupErr := caddyCleanup(); cleanupErr != nil {
			return Result{}, errors.New("Caddy validation scratch cleanup incomplete")
		}
	}
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	if out.overflow || stderr.overflow {
		return Result{}, errors.New("command output limit exceeded")
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return Result{Code: exit.ExitCode(), Stdout: string(out.data)}, nil
		}
		return Result{}, errors.New("command execution failed")
	}
	return Result{Stdout: string(out.data)}, nil
}

// openVerifiedXrayCore verifies installer-supplied identity and trusted
// root-owned parent chain. The executor launches this opened inode via fd,
// eliminating a path-lookup race between the digest check and execution.
func openVerifiedXrayCore(digest string) (*os.File, error) {
	expected, err := hex.DecodeString(digest)
	if err != nil || len(expected) != 32 || strings.ToLower(digest) != digest {
		return nil, errors.New("approved Xray binary digest required")
	}
	for path := filepath.Dir(Xray); ; path = filepath.Dir(path) {
		st, e := os.Lstat(path)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return nil, errors.New("unsafe Xray binary parent")
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 {
			return nil, errors.New("untrusted Xray binary parent")
		}
		if path == "/" {
			break
		}
	}
	f, err := verifiedCheckBinary(Xray, expected)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Nlink != 1 {
		f.Close()
		return nil, errors.New("untrusted Xray binary inode")
	}
	return f, nil
}

func safeStaged(root, path string) error {
	if !stagePath(root, path, false) {
		return errors.New("invalid staged path")
	}
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path {
		return errors.New("unsafe staged path")
	}
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > host.MaxConfigBytes {
		return errors.New("invalid staged file")
	}
	for _, p := range []string{root, host.TransactionStateDir(root), stageDir(root)} {
		i, e := os.Lstat(p)
		if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 || i.Mode().Perm()&0022 != 0 {
			return errors.New("unsafe staging directory")
		}
	}
	return nil
}
