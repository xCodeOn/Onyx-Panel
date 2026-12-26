//go:build linux

package platform

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// NewRuntimeVLESSChecker is the explicit production-only constructor. The
// caller supplies the expected digest from a verified component/installation
// receipt, not from an HTTP form; digest is checked again for each probe.
func NewRuntimeVLESSChecker(domain, executable, expectedSHA256, tempDir string, allowHost bool) (*VLESSChecker, error) {
	if !allowHost {
		return nil, errors.New("host VLESS process use not authorized")
	}
	expected, e := hex.DecodeString(expectedSHA256)
	if e != nil || len(expected) != 32 || !filepath.IsAbs(executable) || filepath.Clean(executable) != executable {
		return nil, errors.New("verified Xray executable and SHA-256 required")
	}
	f, e := verifiedCheckBinary(executable, expected)
	if e != nil {
		return nil, e
	}
	f.Close()
	deps := VLESSCheckDependencies{
		Reserve: reserveCheckPort,
		Launch: func(ctx context.Context, configPath string) (VLESSCheckProcess, error) {
			return launchCheckProcess(ctx, executable, expected, configPath)
		},
		Probe: probeThroughSOCKS,
	}
	return NewVLESSChecker(domain, tempDir, deps)
}
func verifiedCheckBinary(path string, expected []byte) (*os.File, error) {
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path {
		return nil, errors.New("unsafe Xray executable path")
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, errors.New("verified Xray executable unavailable")
	}
	f := os.NewFile(uintptr(fd), path)
	fail := func() (*os.File, error) { f.Close(); return nil, errors.New("Xray executable verification failed") }
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0100 == 0 || st.Mode().Perm()&0022 != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Size() < 100000 || st.Size() > 128<<20 {
		return fail()
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return fail()
	}
	h := sha256.New()
	if n, e := io.Copy(h, io.LimitReader(f, 128<<20+1)); e != nil || n != st.Size() || subtle.ConstantTimeCompare(h.Sum(nil), expected) != 1 {
		return fail()
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return fail()
	}
	return f, nil
}
func reserveCheckPort() (int, func() error, error) {
	l, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if e != nil {
		return 0, nil, e
	}
	return l.Addr().(*net.TCPAddr).Port, l.Close, nil
}

type linuxCheckProcess struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func launchCheckProcess(ctx context.Context, path string, expected []byte, cfg string) (VLESSCheckProcess, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	// Execute the verified opened inode via inherited descriptor rather than
	// looking the path up again after hashing (binary replacement race).
	binary, e := verifiedCheckBinary(path, expected)
	if e != nil {
		return nil, e
	}
	defer binary.Close()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "run", "-c", cfg)
	cmd.Args[0] = path
	cmd.ExtraFiles = []*os.File{binary}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "HOME=" + filepath.Dir(cfg), "XRAY_LOCATION_ASSET=" + filepath.Dir(path)}
	cmd.Dir = filepath.Dir(cfg)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.WaitDelay = 2 * time.Second
	// nil standard streams use /dev/null and avoid leaking proxy diagnostics,
	// UUIDs, endpoints or child pipe backlog back into the admin response.
	if e = cmd.Start(); e != nil {
		return nil, errors.New("Xray startup failed")
	}
	p := &linuxCheckProcess{cmd: cmd, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(p.done) }()
	return p, nil
}
func (p *linuxCheckProcess) Ready(ctx context.Context, port int) error {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-p.done:
			return errors.New("Xray process exited")
		default:
		}
		if ownsCheckPort(p.cmd.Process.Pid, port) {
			select {
			case <-p.done:
				return errors.New("Xray process exited")
			default:
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.done:
			return errors.New("Xray process exited")
		case <-tick.C:
		}
	}
}
func (p *linuxCheckProcess) Stop() error {
	select {
	case <-p.done:
		return nil
	default:
	}
	if e := p.cmd.Process.Signal(syscall.SIGTERM); e != nil && !errors.Is(e, os.ErrProcessDone) {
		_ = p.cmd.Process.Kill()
	}
	select {
	case <-p.done:
		return nil
	case <-time.After(2 * time.Second):
	}
	_ = p.cmd.Process.Kill()
	select {
	case <-p.done:
		return nil
	case <-time.After(2 * time.Second):
		return errors.New("Xray process cleanup unconfirmed")
	}
}

// Check that /proc's listening IPv4 127.0.0.1:port inode belongs to this child.
// A successful connect alone could be a different process after port release.
func ownsCheckPort(pid, port int) bool {
	if pid <= 0 || port < 1024 || port > 65535 {
		return false
	}
	path := fmt.Sprintf("/proc/%d/net/tcp", pid)
	f, e := os.Open(path)
	if e != nil {
		return false
	}
	raw, e := io.ReadAll(io.LimitReader(f, 16<<20))
	f.Close()
	if e != nil || len(raw) >= 16<<20 {
		return false
	}
	target := fmt.Sprintf("0100007F:%04X", port)
	sockets := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 9 && fields[1] == target && fields[3] == "0A" {
			sockets["socket:["+fields[9]+"]"] = true
		}
	}
	if len(sockets) == 0 {
		return false
	}
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, e := os.ReadDir(fdDir)
	if e != nil {
		return false
	}
	for _, entry := range entries {
		v, e := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if e == nil && sockets[v] {
			return true
		}
	}
	return false
}
