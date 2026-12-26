package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

func realLinuxExecutor(c CommandExecutor) bool {
	switch c.(type) {
	case LinuxExecutor, *LinuxExecutor:
		return true
	}
	return false
}
func resetsCounters(steps []host.RuntimeStep) bool {
	for _, s := range steps {
		switch s.Action {
		case protocols.DeployDisable, protocols.DeployRestart, protocols.DeployStart, protocols.DeployRelay, protocols.DeployFirewall, protocols.DeployXray, protocols.DeployTUIC:
			return true
		}
	}
	return false
}
func tuicStagePath(root, path string) bool {
	return cleanRoot(root) && filepath.IsAbs(path) && filepath.Clean(path) == path && filepath.Dir(path) == stageDir(root) && strings.HasPrefix(filepath.Base(path), ".tuic-") && strings.HasSuffix(path, ".json")
}
func verifyTUICBinary(root, expected string) error {
	if !cleanRoot(root) || len(expected) != 64 || strings.ToLower(expected) != expected {
		return errors.New("approved TUIC binary digest required")
	}
	if _, e := hex.DecodeString(expected); e != nil {
		return errors.New("invalid TUIC binary digest")
	}
	path := filepath.Join(root, strings.TrimPrefix(SingBox, "/"))
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path {
		return errors.New("unsafe TUIC binary")
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return errors.New("TUIC binary unavailable")
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	st, e := file.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Mode().Perm()&0111 == 0 || st.Size() > 256<<20 {
		return errors.New("unsafe TUIC binary")
	}
	if root == "/" {
		for p := filepath.Dir(path); p != "/"; p = filepath.Dir(p) {
			i, e := os.Lstat(p)
			if e != nil || !i.IsDir() || i.Mode().Perm()&0022 != 0 {
				return errors.New("unsafe TUIC binary parent")
			}
			if info, ok := i.Sys().(*syscall.Stat_t); !ok || info.Uid != 0 {
				return errors.New("untrusted TUIC binary parent")
			}
		}
		if info, ok := st.Sys().(*syscall.Stat_t); !ok || info.Uid != 0 || info.Nlink != 1 {
			return errors.New("TUIC binary not trusted")
		}
	}
	h := sha256.New()
	if _, e = io.Copy(h, io.LimitReader(file, (256<<20)+1)); e != nil || hex.EncodeToString(h.Sum(nil)) != expected {
		return errors.New("TUIC binary digest mismatch")
	}
	return nil
}
func (r *Runner) tuicCore(ctx context.Context) error {
	if e := verifyTUICBinary(r.Root, r.TUICCoreSHA256); e != nil {
		return e
	}
	v, e := r.call(ctx, SingBox, "version")
	if e != nil || v.Code != 0 {
		return errors.New("TUIC version unavailable")
	}
	if e = protocols.VerifyTUICStatsBuild(v.Stdout); e != nil {
		return errors.New("TUIC build lacks required features")
	}
	return nil
}
func (r *Runner) validateTUIC(ctx context.Context, file string) error {
	if e := safeStaged(r.Root, file); e != nil {
		return e
	}
	if e := r.tuicCore(ctx); e != nil {
		return e
	}
	raw, e := privateFile(file, host.MaxConfigBytes)
	if e != nil {
		return e
	}
	temp, e := os.CreateTemp(stageDir(r.Root), ".tuic-*.json")
	if e != nil {
		return e
	}
	name := temp.Name()
	defer os.Remove(name)
	if _, e = temp.Write(raw); e == nil {
		e = temp.Sync()
	}
	ce := temp.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return r.ok(ctx, SingBox, "check", "-c", name)
}
func (r *Runner) syncTUIC(ctx context.Context) error {
	// Even disable requires previously validated installed binary in this typed
	// path. Unknown backend must never be treated as managed successful runtime.
	if e := r.tuicCore(ctx); e != nil {
		return e
	}
	p := filepath.Join(r.Root, strings.TrimPrefix(host.TUICConfig, "/"))
	raw, e := privateFile(p, host.MaxConfigBytes)
	if e != nil {
		return e
	}
	var config struct {
		Inbounds []json.RawMessage `json:"inbounds"`
	}
	if json.Unmarshal(raw, &config) != nil || config.Inbounds == nil {
		return errors.New("invalid TUIC config inbounds")
	}
	if len(config.Inbounds) == 0 {
		return r.system(ctx, "disable", "--now", host.TUICUnit)
	}
	if e = r.system(ctx, "enable", host.TUICUnit); e != nil {
		return e
	}
	if e = r.system(ctx, "restart", host.TUICUnit); e != nil {
		return e
	}
	return r.health(ctx, host.TUICUnit)
}
