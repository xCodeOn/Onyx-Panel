package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// RelayAdapter validates the actual credential catalog, preserves unmanaged
// entries and verifies that the exact validated candidate was published.
// Runner executes the ordered service restart after backend health checks.
type RelayAdapter struct {
	Root      string
	Commands  CommandExecutor
	mu        sync.Mutex
	candidate string
}

var _ Adapter = (*RelayAdapter)(nil)
var panelRelayName = regexp.MustCompile("^panel:[a-f0-9]{16}$")
var relaySecret = regexp.MustCompile("^[a-fA-F0-9]{32}$")

func digestFile(path string) (string, error) {
	b, e := privateFile(path, host.MaxConfigBytes)
	if e != nil {
		return "", e
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}
func privateFile(path string, max int) ([]byte, error) {
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path {
		return nil, errors.New("invalid private file path")
	}
	i, e := os.Lstat(path)
	if e != nil || !i.Mode().IsRegular() || i.Size() > int64(max) || i.Mode().Perm()&0027 != 0 {
		return nil, errors.New("unsafe private file")
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !os.SameFile(i, fi) || !fi.Mode().IsRegular() {
		return nil, errors.New("changed private file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return nil, errors.New("unsafe linked private file")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e != nil || len(b) > max {
		return nil, errors.New("invalid private file")
	}
	return b, nil
}
func parseRelay(raw []byte) ([]store.Document, error) {
	var root store.Document
	if json.Unmarshal(raw, &root) != nil || root == nil {
		return nil, errors.New("invalid relay catalog")
	}
	rows := store.Array(root["profiles"])
	if rows == nil {
		return nil, errors.New("missing relay profiles")
	}
	if len(rows) > 2048 {
		return nil, errors.New("relay profile limit")
	}
	out := []store.Document{}
	seen := map[string]bool{}
	for _, v := range rows {
		row := store.Object(v)
		name := store.String(row["name"])
		if row == nil || name == "" || seen[name] {
			return nil, errors.New("invalid relay profile")
		}
		seen[name] = true
		if strings.HasPrefix(name, "panel:") {
			if !panelRelayName.MatchString(name) || !relaySecret.MatchString(store.String(row["secret"])) || store.String(row["carrier_mode"]) != "https" {
				return nil, errors.New("invalid managed relay profile")
			}
			h, p, e := net.SplitHostPort(store.String(row["backend"]))
			n, en := strconv.Atoi(p)
			if e != nil || en != nil || h != "127.0.0.1" || n < 1 || n > 65535 {
				return nil, errors.New("invalid managed relay backend")
			}
		}
		out = append(out, row)
	}
	return out, nil
}
func relayOwnedDiffOK(before, next []byte) bool {
	b, e := parseRelay(before)
	if e != nil {
		return false
	}
	n, e := parseRelay(next)
	if e != nil {
		return false
	}
	unmanaged := func(a []store.Document) []store.Document {
		out := []store.Document{}
		for _, p := range a {
			if !strings.HasPrefix(store.String(p["name"]), "panel:") {
				out = append(out, p)
			}
		}
		return out
	}
	bb, _ := json.Marshal(unmanaged(b))
	nn, _ := json.Marshal(unmanaged(n))
	if string(bb) != string(nn) {
		return false
	}
	// Preserve all unmanaged root fields as well.
	var oldRoot, newRoot store.Document
	_ = json.Unmarshal(before, &oldRoot)
	_ = json.Unmarshal(next, &newRoot)
	delete(oldRoot, "profiles")
	delete(newRoot, "profiles")
	bb, _ = json.Marshal(oldRoot)
	nn, _ = json.Marshal(newRoot)
	return string(bb) == string(nn)
}
func (r *RelayAdapter) published() string {
	return filepath.Join(r.Root, strings.TrimPrefix(host.RelayProfiles, "/"))
}
func (r *RelayAdapter) Validate(_ context.Context, configs []host.StagedConfig) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.candidate = ""
	if len(configs) != 1 || configs[0].Path != host.RelayProfiles || safeStaged(r.Root, configs[0].File) != nil {
		return errors.New("invalid relay staged catalog")
	}
	before, e := privateFile(r.published(), host.MaxConfigBytes)
	if e != nil {
		return e
	}
	next, e := privateFile(configs[0].File, host.MaxConfigBytes)
	if e != nil || !relayOwnedDiffOK(before, next) {
		return errors.New("relay unmanaged data changed")
	}
	h := sha256.Sum256(next)
	r.candidate = hex.EncodeToString(h[:])
	return nil
}

type relaySnapshot struct{ Before, After string }

func (r *RelayAdapter) Snapshot(_ context.Context, steps []host.RuntimeStep) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(steps) != 1 || steps[0].Action != protocols.DeployRelay || r.candidate == "" {
		return nil, errors.New("relay candidate not validated")
	}
	old, e := digestFile(r.published())
	if e != nil {
		return nil, e
	}
	return json.Marshal(relaySnapshot{old, r.candidate})
}
func (r *RelayAdapter) Apply(_ context.Context, step host.RuntimeStep) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if step.Action != protocols.DeployRelay || r.candidate == "" {
		return errors.New("relay candidate absent")
	}
	h, e := digestFile(r.published())
	if e != nil || h != r.candidate {
		return errors.New("relay publication mismatch")
	}
	return nil
}
func (r *RelayAdapter) Restore(_ context.Context, snapshot []byte, steps []host.RuntimeStep) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(steps) != 1 || steps[0].Action != protocols.DeployRelay {
		return errors.New("invalid relay rollback steps")
	}
	var s relaySnapshot
	if json.Unmarshal(snapshot, &s) != nil || len(s.Before) != 64 || len(s.After) != 64 {
		return errors.New("invalid relay snapshot")
	}
	h, e := digestFile(r.published())
	if e != nil || h != s.Before {
		return errors.New("old relay catalog not restored")
	}
	r.candidate = ""
	return nil
}
func (r *RelayAdapter) VerifyRelay(ctx context.Context) error {
	runner := Runner{Root: r.Root, Commands: r.Commands}
	for _, port := range []int{8080, 8081} {
		if e := runner.wait(ctx, func(c context.Context) bool {
			v, e := runner.call(c, SS, "-H", "-ltn", "sport = :"+strconv.Itoa(port))
			if e != nil || v.Code != 0 {
				return false
			}
			for _, line := range strings.Split(v.Stdout, "\n") {
				f := strings.Fields(line)
				if len(f) >= 5 && f[0] == "LISTEN" && f[3] == "127.0.0.1:"+strconv.Itoa(port) {
					return true
				}
			}
			return false
		}); e != nil {
			return e
		}
	}
	return nil
}
