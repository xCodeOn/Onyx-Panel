package migrate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInstallerLockNonblockingAndGuard(t *testing.T) {
	if _, e := AcquireInstallerLock(context.Background(), "/", nil); !errors.Is(e, ErrProductionLocked) {
		t.Fatal("host lock preview bypass", e)
	}
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	first, e := AcquireInstallerLock(context.Background(), root, nil)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if second, e := AcquireInstallerLock(ctx, root, nil); e == nil {
		second.Close()
		t.Fatal("concurrent installation admitted")
	}
	first.Close()
	second, e := AcquireInstallerLock(context.Background(), root, nil)
	if e != nil {
		t.Fatal(e)
	}
	second.Close()
	path := filepath.Join(root, "run/lock/onyx-panel.lock")
	_ = os.Remove(path)
	if e = os.Symlink("/etc/passwd", path); e != nil {
		t.Fatal(e)
	}
	if v, e := AcquireInstallerLock(context.Background(), root, nil); e == nil {
		v.Close()
		t.Fatal("lock symlink accepted")
	}
}
