// Package store reads and writes Onyx's existing JSON documents without changing
// their schema. All mutations are explicit; malformed data fails closed.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const MaxJSONSize int64 = 64 << 20

// Document preserves unknown keys and json.Number preserves counters larger
// than the exact integer range of float64.
type Document = map[string]any

type Paths struct {
	StateDir, ConfigDir                                                       string
	Data, Users, Traffic, Metrics, MetricsError, TrafficMonth, TrafficHistory string
	Diagnostics, LoginBans, ClientChecks, SessionKey, PrimarySecret           string
}

func paths(state, config string) Paths {
	return Paths{StateDir: state, ConfigDir: config,
		Data: filepath.Join(state, "data.json"), Users: filepath.Join(config, "users.json"),
		Traffic: filepath.Join(state, "traffic.json"), Metrics: filepath.Join(state, "metrics.json"),
		MetricsError: filepath.Join(state, "metrics-error.json"), TrafficMonth: filepath.Join(state, "traffic-month.json"),
		TrafficHistory: filepath.Join(state, "traffic-history.json"), Diagnostics: filepath.Join(state, "diagnostics.json"),
		LoginBans: filepath.Join(state, "login-bans.json"), ClientChecks: filepath.Join(state, "client-checks.json"),
		SessionKey: filepath.Join(state, "session.key"), PrimarySecret: filepath.Join(config, "primary-secret")}
}

// LegacyPaths is the original installation layout. Under is intended for
// isolated tests or an explicitly configured alternative root.
func LegacyPaths() Paths { return paths("/var/lib/onyx-panel", "/etc/onyx-panel") }
func Under(root string) Paths {
	return paths(filepath.Join(root, "var/lib/onyx-panel"), filepath.Join(root, "etc/onyx-panel"))
}

func regularFile(path string, flags int, permissions uint32) (*os.File, error) {
	// Never follow a symlink at the final path. Parent directories must be
	// administrator-owned; caller controls them, never an HTTP parameter.
	fd, e := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, permissions)
	if e != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: e}
	}
	f := os.NewFile(uintptr(fd), path)
	info, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, e
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("non-regular state file: %s", path)
	}
	return f, nil
}

func ReadJSON(path string, dst any) error {
	f, e := regularFile(path, syscall.O_RDONLY, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return e
	}
	if info.Size() > MaxJSONSize {
		return fmt.Errorf("JSON state exceeds %d bytes", MaxJSONSize)
	}
	r := &io.LimitedReader{R: f, N: MaxJSONSize + 1}
	dec := json.NewDecoder(r)
	dec.UseNumber()
	if e = dec.Decode(dst); e != nil {
		return fmt.Errorf("decode JSON: %w", e)
	}
	var trailing any
	if e = dec.Decode(&trailing); e != io.EOF {
		return errors.New("JSON state contains invalid trailing data")
	}
	if r.N <= 0 {
		return errors.New("JSON state exceeds size limit")
	}
	return nil
}
func ReadObject(path string) (Document, error) {
	var d Document
	e := ReadJSON(path, &d)
	if e == nil && d == nil {
		e = errors.New("state is not a JSON object")
	}
	return d, e
}

// ReadOrEmpty is explicit legacy-style optional-file handling. It initializes
// missing files only; invalid, unreadable or corrupt files are not ignored.
func ReadOrEmpty(path string) (Document, error) {
	d, e := ReadObject(path)
	if errors.Is(e, os.ErrNotExist) {
		return Document{}, nil
	}
	return d, e
}

// AtomicJSON creates a private, uniquely named temporary sibling, syncs its
// contents, atomically replaces the target and syncs the parent directory.
// Existing file ownership and mode are kept private, not copied from an
// untrusted state file.
func AtomicJSON(path string, v any) error {
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if info, e := os.Lstat(path); e == nil && !info.Mode().IsRegular() {
		return errors.New("refusing to replace non-regular state file")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	f, e := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	enc := json.NewEncoder(f)
	if e = enc.Encode(v); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(tmp, path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

// WithLock serializes cooperative writers across threads and processes.
// Existing lock names may be supplied for interoperability with legacy jobs.
func WithLock(lockPath string, fn func() error) error {
	if e := os.MkdirAll(filepath.Dir(lockPath), 0700); e != nil {
		return e
	}
	// Existing lock files must be empty, private, owned by this process's
	// effective UID, and have exactly one link. Never repair arbitrary files
	// by chmod: a hostile hardlink could change an unrelated inode.
	f, e := regularFile(lockPath, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL, 0600)
	created := e == nil
	if errors.Is(e, os.ErrExist) {
		f, e = regularFile(lockPath, syscall.O_RDWR, 0)
	}
	if e != nil {
		return e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil {
		return e
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || fi.Size() != 0 {
		return errors.New("unsafe state lock file")
	}
	if created {
		if e = f.Chmod(0600); e != nil {
			return e
		}
	} else if fi.Mode() != 0600 {
		return errors.New("state lock permissions must be private")
	}
	for {
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(e, syscall.EINTR) {
			break
		}
	}
	if e != nil {
		return e
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}
func UpdateObject(path string, fn func(Document) error) error {
	return WithLock(path+".lock", func() error {
		d, e := ReadOrEmpty(path)
		if e != nil {
			return e
		}
		if e = fn(d); e != nil {
			return e
		}
		return AtomicJSON(path, d)
	})
}

// Helpers do not truncate large exact counters or coerce malformed objects into
// valid state. Conversion of unsupported values returns the zero/default.
func Object(v any) Document {
	if d, ok := v.(map[string]any); ok && d != nil {
		return d
	}
	return nil
}
func Array(v any) []any {
	if a, ok := v.([]any); ok && a != nil {
		return a
	}
	return nil
}
func String(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
func Integer(v any) int64 {
	switch x := v.(type) {
	case json.Number:
		i, _ := x.Int64()
		return i
	case string:
		i, _ := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return i
	case int:
		return int64(x)
	case int64:
		return x
	case int32:
		return int64(x)
	case uint64:
		if x <= 9223372036854775807 {
			return int64(x)
		}
	case float64:
		if x >= -9223372036854775808 && x < 9223372036854775808 {
			return int64(x)
		}
	}
	return 0
}
func Boolean(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		return Integer(x) != 0
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return false
}
