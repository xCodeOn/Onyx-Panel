package backup

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const restoreDir = "var/lib/onyx-panel"
const restoreJournal = restoreDir + "/restore-journal.json"
const maxJournal = 18 << 20
const preserveMode = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky

// RestoreHooks are called while the restore lock is held and all other writers
// must be quiesced by the integrator. Reconcile validates and applies runtime
// services for the installed plan. Rollback reconciles the restored OLD files,
// including service configs outside the archive. Both must be idempotent.
type RestoreHooks struct {
	Reconcile func(RestorePlan) error
	Rollback  func() error
	// Optional external-worker hooks are an inseparable set. Journal records
	// that external recovery callbacks are required, so in-process recovery
	// cannot remove its receipt before the durable external job is advanced.
	ExternalID     string
	BeforeRollback func() error
	OnCommitted    func() error
	OnRolledBack   func() error
	// Ownership comes from trusted deployment configuration, never the archive.
	Ownership *RestoreOwnership
	// Typed external reconciliation owns derived executable artifacts.
	DeferDerived bool
}

// RestoreOwnership supplies the verified numeric group of the installed Xray
// service. Only a new Xray config uses this policy: root:xray, mode 0640.
type RestoreOwnership struct{ XrayGID int }
type fileOwner struct {
	UID int `json:"uid"`
	GID int `json:"gid"`
}

func validOwner(o *fileOwner) bool {
	return o != nil && o.UID >= 0 && o.GID >= 0 && uint64(o.UID) < 0xffffffff && uint64(o.GID) < 0xffffffff
}
func sameOwner(a, b *fileOwner) bool         { return validOwner(a) && validOwner(b) && *a == *b }
func processOwner() *fileOwner               { return &fileOwner{os.Geteuid(), os.Getegid()} }
func statOwner(s *syscall.Stat_t) *fileOwner { return &fileOwner{int(s.Uid), int(s.Gid)} }
func plainMetadata(fd int) error {
	n, e := unix.Flistxattr(fd, nil)
	if e != nil {
		return errors.New("cannot establish restore file ACL/xattr metadata")
	}
	if n != 0 {
		return errors.New("restore file ACL/xattr requires explicit migration")
	}
	return nil
}

// Refuse inherited default ACL on every directory within the restore root,
// before creating any file or directory. We cannot reproduce ACL metadata.
func plainDirectoryACL(fd int) error {
	n, e := unix.Flistxattr(fd, nil)
	if e != nil || n < 0 || n > 64<<10 {
		return errors.New("cannot establish restore directory default ACL")
	}
	if n == 0 {
		return nil
	}
	buf := make([]byte, n)
	n, e = unix.Flistxattr(fd, buf)
	if e != nil || n > len(buf) {
		return errors.New("cannot establish restore directory default ACL")
	}
	return validateDirectoryACLNames(buf[:n])
}
func validateDirectoryACLNames(buf []byte) error {
	if len(buf) > 0 && buf[len(buf)-1] != 0 {
		return errors.New("malformed directory xattr list")
	}
	for _, name := range strings.Split(string(buf), "\x00") {
		if name == "system.posix_acl_default" {
			return errors.New("restore directory has unsupported default ACL")
		}
	}
	return nil
}
func restoreDigest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func validDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == sha256.Size
}
func regularMetadata(fd int) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	if e := syscall.Fstat(fd, &st); e != nil {
		return st, e
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return st, errors.New("unsafe linked or nonregular restore file")
	}
	if e := plainMetadata(fd); e != nil {
		return st, e
	}
	return st, nil
}
func unchangedStat(a, b syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Nlink == b.Nlink && a.Size == b.Size && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Ctim == b.Ctim && a.Mtim == b.Mtim
}
func xrayMode(m os.FileMode) bool { return m == 0400 || m == 0440 || m == 0600 || m == 0640 }

const journalVersion = 2

type oldEntry struct {
	Name         string      `json:"name"`
	Exists       bool        `json:"exists"`
	Mode         os.FileMode `json:"mode"`
	Data         []byte      `json:"data"`
	Owner        *fileOwner  `json:"owner,omitempty"`
	InstallOwner *fileOwner  `json:"install_owner"`
	InstallMode  os.FileMode `json:"install_mode"`
	InstallSHA   string      `json:"install_sha256"`
}
type journal struct {
	Version       int        `json:"version"`
	Runtime       bool       `json:"runtime"`
	Committed     bool       `json:"committed"`
	ExternalHooks bool       `json:"external_hooks,omitempty"`
	ExternalID    string     `json:"external_id,omitempty"`
	Entries       []oldEntry `json:"entries"`
}
type envelope struct {
	SHA     string          `json:"sha256"`
	Payload json.RawMessage `json:"payload"`
}

// fd-relative operations disallow every symlink component, including root.
// Caller must keep this state tree private and stop unrelated writers; locking
// a restore cannot suspend separate daemons or uncooperative processes.
type rooted struct{ fd int }

func openRoot(root string) (*rooted, error) {
	abs, e := filepath.Abs(root)
	if e != nil {
		return nil, e
	}
	fd, e := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	for _, part := range strings.Split(strings.TrimPrefix(abs, "/"), "/") {
		if part == "" {
			continue
		}
		next, e := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
	}
	return &rooted{fd}, nil
}
func (r *rooted) parent(rel string, create bool) (int, string, error) {
	if filepath.IsAbs(rel) || filepath.Clean(rel) != rel || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return -1, "", errors.New("invalid restore path")
	}
	fd, e := syscall.Dup(r.fd)
	if e != nil {
		return -1, "", e
	}
	syscall.CloseOnExec(fd)
	if e = plainDirectoryACL(fd); e != nil {
		syscall.Close(fd)
		return -1, "", e
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		next, e := syscall.Openat(fd, p, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e == syscall.ENOENT && create {
			e = syscall.Mkdirat(fd, p, 0700)
			if e == nil || e == syscall.EEXIST {
				e = syscall.Fsync(fd)
			}
			if e == nil {
				next, e = syscall.Openat(fd, p, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			}
		}
		syscall.Close(fd)
		if e != nil {
			return -1, "", e
		}
		fd = next
		if e = plainDirectoryACL(fd); e != nil {
			syscall.Close(fd)
			return -1, "", e
		}
	}
	return fd, parts[len(parts)-1], nil
}
func (r *rooted) open(rel string, flags int, mode uint32) (*os.File, error) {
	fd, n, e := r.parent(rel, flags&syscall.O_CREAT != 0)
	if e != nil {
		return nil, e
	}
	defer syscall.Close(fd)
	f, e := syscall.Openat(fd, n, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, mode)
	if e != nil {
		return nil, e
	}
	out := os.NewFile(uintptr(f), n)
	st, e := out.Stat()
	if e != nil || !st.Mode().IsRegular() {
		out.Close()
		return nil, errors.New("restore path not regular")
	}
	return out, nil
}

// New Xray config belongs in the installer's already verified root:xray
// 0750 directory. Creating it with generic private 0700 would prevent the
// unprivileged Xray service from reading even a correctly owned config.
func (r *rooted) validateNewXrayParent(rel string, owner *fileOwner) error {
	fd, _, e := r.parent(rel, false)
	if e != nil {
		return errors.New("trusted Xray configuration directory required")
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if e = syscall.Fstat(fd, &st); e != nil || !sameOwner(statOwner(&st), owner) || st.Mode&07777 != 0750 {
		return errors.New("Xray configuration directory must be root:xray mode 0750")
	}
	return nil
}
func (r *rooted) read(rel string, limit int) ([]byte, os.FileMode, error) {
	b, m, _, e := r.readOwned(rel, limit)
	return b, m, e
}
func (r *rooted) readOwned(rel string, limit int) ([]byte, os.FileMode, *fileOwner, error) {
	f, e := r.open(rel, syscall.O_RDONLY, 0)
	if e != nil {
		return nil, 0, nil, e
	}
	defer f.Close()
	fd := int(f.Fd())
	before, e := regularMetadata(fd)
	if e != nil {
		return nil, 0, nil, e
	}
	st, e := f.Stat()
	if e != nil {
		return nil, 0, nil, e
	}
	if st.Size() > int64(limit) {
		return nil, 0, nil, errors.New("restore file exceeds limit")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil {
		return nil, 0, nil, e
	}
	if len(b) > limit {
		return nil, 0, nil, errors.New("restore file exceeds limit")
	}
	after, e := regularMetadata(fd)
	if e != nil || !unchangedStat(before, after) {
		return nil, 0, nil, errors.New("restore file changed during read")
	}
	return b, st.Mode() & preserveMode, statOwner(&before), nil
}

// checkedTarget opens the actual inode without following links and verifies
// the expected owner. A nil owner means it must not exist.
func checkedTarget(fd int, n string, expected *fileOwner, allowMissing bool) (syscall.Stat_t, bool, error) {
	var missing syscall.Stat_t
	x, e := syscall.Openat(fd, n, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e == syscall.ENOENT && allowMissing {
		return missing, false, nil
	}
	if e != nil {
		return missing, false, e
	}
	defer syscall.Close(x)
	st, e := regularMetadata(x)
	if e != nil {
		return st, true, e
	}
	if !sameOwner(statOwner(&st), expected) {
		return st, true, errors.New("restore target ownership conflict")
	}
	return st, true, nil
}
func recheckTarget(fd int, n string, before syscall.Stat_t, exists bool, owner *fileOwner) error {
	after, still, e := checkedTarget(fd, n, owner, !exists)
	if e != nil {
		return e
	}
	if still != exists || (exists && !unchangedStat(before, after)) {
		return errors.New("restore target changed before replacement")
	}
	return nil
}
func (r *rooted) write(rel string, b []byte, mode os.FileMode) error {
	return r.writeOwned(rel, b, mode, processOwner(), processOwner(), true)
}
func (r *rooted) writeOwned(rel string, b []byte, mode os.FileMode, owner, expected *fileOwner, allowMissing bool) error {
	if !validOwner(owner) || mode&^preserveMode != 0 {
		return errors.New("invalid restore ownership policy")
	}
	fd, n, e := r.parent(rel, true)
	if e != nil {
		return e
	}
	defer syscall.Close(fd)
	before, exists, e := checkedTarget(fd, n, expected, allowMissing)
	if e != nil {
		return e
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	tmp := ".onyx-restore-" + hex.EncodeToString(nonce[:])
	w, e := syscall.Openat(fd, tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	defer syscall.Unlinkat(fd, tmp)
	f := os.NewFile(uintptr(w), tmp)
	if st, err := regularMetadata(w); err != nil {
		e = err
	} else if !sameOwner(statOwner(&st), owner) {
		e = f.Chown(owner.UID, owner.GID)
	}
	if e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		st, err := regularMetadata(w)
		fi, fe := f.Stat()
		if err != nil || fe != nil || !sameOwner(statOwner(&st), owner) || fi.Mode()&preserveMode != mode {
			e = errors.New("cannot establish exact restore ownership and mode")
		}
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = recheckTarget(fd, n, before, exists, expected); e != nil {
		return e
	}
	if e = syscall.Renameat(fd, tmp, fd, n); e != nil {
		return e
	}
	return syscall.Fsync(fd)
}
func (r *rooted) remove(rel string) error { return r.removeOwned(rel, processOwner()) }
func (r *rooted) removeOwned(rel string, expected *fileOwner) error {
	fd, n, e := r.parent(rel, false)
	if e == syscall.ENOENT {
		return nil
	}
	if e != nil {
		return e
	}
	defer syscall.Close(fd)
	before, exists, e := checkedTarget(fd, n, expected, true)
	if e != nil {
		return e
	}
	if !exists {
		return syscall.Fsync(fd)
	}
	if e = recheckTarget(fd, n, before, true, expected); e != nil {
		return e
	}
	if e = syscall.Unlinkat(fd, n); e != nil && e != syscall.ENOENT {
		return e
	}
	return syscall.Fsync(fd)
}
func withRestore(root string, fn func(*rooted) error) error {
	r, e := openRoot(root)
	if e != nil {
		return e
	}
	defer syscall.Close(r.fd)
	f, e := r.open(restoreDir+"/restore.lock", syscall.O_RDWR|syscall.O_CREAT, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	// The lock inode must belong exclusively to this transaction; chmod
	// on a hardlink would alter the permissions of an unrelated file.
	st, e := regularMetadata(int(f.Fd()))
	if e != nil || !sameOwner(statOwner(&st), processOwner()) {
		return errors.New("unsafe restore lock metadata or owner")
	}
	if e = f.Chmod(0600); e != nil {
		return e
	}
	for {
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if e != syscall.EINTR {
			break
		}
	}
	if e != nil {
		return e
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn(r)
}
func entryPath(n string) (string, error) {
	p, e := destination("/", n)
	return strings.TrimPrefix(p, "/"), e
}
func saveJournal(r *rooted, j journal) error {
	p, e := json.Marshal(j)
	if e != nil {
		return e
	}
	h := sha256.Sum256(p)
	b, e := json.Marshal(envelope{hex.EncodeToString(h[:]), p})
	if e != nil {
		return e
	}
	if len(b) > maxJournal {
		return errors.New("restore journal exceeds limit")
	}
	return r.write(restoreJournal, b, 0600)
}
func loadJournal(r *rooted) (*journal, error) {
	b, m, owner, e := r.readOwned(restoreJournal, maxJournal)
	if e == syscall.ENOENT {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if m != 0600 || !sameOwner(owner, processOwner()) {
		return nil, errors.New("restore journal not private")
	}
	var env envelope
	if e = json.Unmarshal(b, &env); e != nil {
		return nil, errors.New("invalid restore journal")
	}
	h := sha256.Sum256(env.Payload)
	if env.SHA != hex.EncodeToString(h[:]) {
		return nil, errors.New("restore journal checksum mismatch")
	}
	var j journal
	if e = json.Unmarshal(env.Payload, &j); e != nil || j.Version != journalVersion || (j.ExternalHooks && !validExternalID(j.ExternalID)) || (!j.ExternalHooks && j.ExternalID != "") || len(j.Entries) > MaxEntries || len(j.Entries) == 0 {
		return nil, errors.New("invalid restore journal metadata")
	}
	seen := map[string]bool{}
	total := 0
	for _, s := range j.Entries {
		if _, e = entryPath(s.Name); e != nil || seen[s.Name] || s.Mode&^preserveMode != 0 || len(s.Data) > MaxFile || (!s.Exists && (len(s.Data) != 0 || s.Mode != 0 || s.Owner != nil)) || !validOwner(s.InstallOwner) || !validDigest(s.InstallSHA) || (s.Exists && !sameOwner(s.Owner, s.InstallOwner)) || s.InstallMode&^preserveMode != 0 {
			return nil, errors.New("invalid restore journal entry")
		}
		if s.Name == "onyx-xray/config.json" {
			if !xrayMode(s.InstallMode) || (s.Exists && s.Mode != s.InstallMode) || (!s.Exists && (s.InstallOwner.UID != 0 || s.InstallOwner.GID == 0 || s.InstallMode != 0640)) {
				return nil, errors.New("invalid Xray restore ownership policy")
			}
		} else if s.InstallMode != 0600 || (!s.Exists && !sameOwner(s.InstallOwner, processOwner())) {
			return nil, errors.New("invalid restore ownership policy")
		}
		total += len(s.Data)
		if total > MaxArchive {
			return nil, errors.New("restore journal exceeds state limit")
		}
		seen[s.Name] = true
	}
	return &j, nil
}

// Compare the current inode contents, mode and owner with the captured old
// or installed state. Same-owner external edits are also conflicts; do not
// destroy their data or remove the journal in an attempted rollback.
func entryState(r *rooted, s oldEntry) (old, installed, missing bool, e error) {
	p, _ := entryPath(s.Name)
	b, m, o, e := r.readOwned(p, MaxFile)
	if e == syscall.ENOENT {
		return !s.Exists, false, true, nil
	}
	if e != nil {
		return false, false, false, e
	}
	d := restoreDigest(b)
	old = s.Exists && sameOwner(o, s.Owner) && m == s.Mode && d == restoreDigest(s.Data)
	installed = sameOwner(o, s.InstallOwner) && m == s.InstallMode && d == s.InstallSHA
	if !old && !installed {
		return false, false, false, errors.New("restore target contents, mode or ownership conflict")
	}
	return old, installed, false, nil
}
func validExternalID(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 16 && strings.ToLower(s) == s
}
func completeExternalHooks(h RestoreHooks) bool {
	return validExternalID(h.ExternalID) && h.BeforeRollback != nil && h.OnCommitted != nil && h.OnRolledBack != nil
}
func rollbackJournal(r *rooted, j *journal, h RestoreHooks) error {
	if j.ExternalHooks && (!completeExternalHooks(h) || h.ExternalID != j.ExternalID) {
		return errors.New("external restore hooks required; journal retained")
	}
	if j.Runtime && h.Rollback == nil {
		return errors.New("runtime rollback hook required; restore journal retained")
	}
	if j.ExternalHooks {
		if e := h.BeforeRollback(); e != nil {
			return errors.New("runtime quiescence not confirmed; journal retained")
		}
	}
	var failed bool
	for i := len(j.Entries) - 1; i >= 0; i-- {
		s := j.Entries[i]
		p, _ := entryPath(s.Name)
		old, _, _, e := entryState(r, s)
		if e != nil {
			failed = true
			continue
		}
		if old {
			continue
		}
		if !s.Exists && s.Name == "onyx-xray/config.json" {
			if e = r.validateNewXrayParent(p, s.InstallOwner); e != nil {
				failed = true
				continue
			}
		}
		if s.Exists {
			e = r.writeOwned(p, s.Data, s.Mode, s.Owner, s.InstallOwner, true)
		} else {
			e = r.removeOwned(p, s.InstallOwner)
		}
		if e != nil {
			failed = true
		}
	}
	if failed {
		return errors.New("restore rollback incomplete; journal retained")
	}
	if j.Runtime {
		if e := h.Rollback(); e != nil {
			return errors.New("runtime rollback failed; journal retained")
		}
	}
	if j.ExternalHooks {
		if e := h.OnRolledBack(); e != nil {
			return errors.New("external rollback receipt not confirmed; journal retained")
		}
	}
	return r.remove(restoreJournal)
}

// RecoverDurable must be called before starting services or accepting state
// mutations. A committed marker is cleaned up; any prepared transaction is
// rolled back to exact saved files, then its prior runtime is reconciled.
func RecoverDurable(root string, h RestoreHooks) error {
	return withRestore(root, func(r *rooted) error { return recoverLocked(r, h) })
}
func recoverLocked(r *rooted, h RestoreHooks) error {
	j, e := loadJournal(r)
	if e != nil || j == nil {
		return e
	}
	if h.ExternalID != "" && (!j.ExternalHooks || j.ExternalID != h.ExternalID) {
		return errors.New("unrelated restore journal; explicit recovery required")
	}
	if j.ExternalHooks && (!completeExternalHooks(h) || h.ExternalID != j.ExternalID) {
		return errors.New("external restore hooks required; journal retained")
	}
	if j.Committed {
		if j.ExternalHooks {
			if e = h.OnCommitted(); e != nil {
				return errors.New("external commit receipt not confirmed; journal retained")
			}
		}
		return r.remove(restoreJournal)
	}
	return rollbackJournal(r, j, h)
}

// ApplyDurable commits only after real runtime reconciliation. Caller must
// stop concurrent state mutations and provide both service callbacks.
func ApplyDurable(root, domain, version string, a *Archive, now time.Time, h RestoreHooks) (string, error) {
	if h.DeferDerived && !completeExternalHooks(h) {
		return "", errors.New("deferred executable artifacts require external restore coordinator")
	}
	if (h.ExternalID != "" || h.BeforeRollback != nil || h.OnCommitted != nil || h.OnRolledBack != nil) && !completeExternalHooks(h) {
		return "", errors.New("all external restore hooks required")
	}
	if h.Reconcile == nil || h.Rollback == nil {
		return "", errors.New("both runtime restore hooks required")
	}
	return applyTransaction(root, domain, version, a, now, true, h)
}
func applyTransaction(root, domain, version string, a *Archive, now time.Time, runtime bool, h RestoreHooks) (string, error) {
	if a == nil {
		return "", errors.New("nil archive")
	}
	if _, e := Encode(a, now); e != nil {
		return "", e
	}
	var snapshot string
	err := withRestore(root, func(r *rooted) error {
		if completeExternalHooks(h) {
			pending, e := loadJournal(r)
			if e != nil {
				return e
			}
			if pending != nil {
				return errors.New("external restore requires explicit prior recovery")
			}
		} else if e := recoverLocked(r, h); e != nil {
			return e
		}
		raw, _, e := r.read(restoreDir+"/data.json", MaxFile)
		if e != nil {
			return e
		}
		current, e := decode(raw)
		if e != nil {
			return e
		}
		plan, e := Plan(a, domain, current)
		if e != nil {
			return e
		}
		names := make([]string, 0, len(plan.Files))
		for n := range plan.Files {
			names = append(names, n)
		}
		sort.Strings(names)
		j := journal{Version: journalVersion, Runtime: runtime, ExternalHooks: completeExternalHooks(h), ExternalID: h.ExternalID}
		total := 0
		for _, n := range names {
			p, e := entryPath(n)
			if e != nil {
				return e
			}
			b, m, owner, e := r.readOwned(p, MaxFile)
			s := oldEntry{Name: n, InstallMode: 0600, InstallOwner: processOwner(), InstallSHA: restoreDigest(plan.Files[n])}
			if e == nil {
				s.Exists = true
				s.Mode = m
				s.Data = b
				s.Owner = owner
				s.InstallOwner = owner
			} else if e != syscall.ENOENT {
				return e
			}
			if n == "onyx-xray/config.json" {
				if s.Exists {
					if !xrayMode(s.Mode) {
						return errors.New("unsafe existing Xray configuration mode")
					}
					s.InstallMode = s.Mode
				} else {
					if h.Ownership == nil {
						return errors.New("new Xray configuration requires trusted root:xray ownership")
					}
					s.InstallOwner = &fileOwner{UID: 0, GID: h.Ownership.XrayGID}
					s.InstallMode = 0640
					if !validOwner(s.InstallOwner) || s.InstallOwner.GID == 0 {
						return errors.New("invalid trusted Xray group")
					}
					if e = r.validateNewXrayParent(p, s.InstallOwner); e != nil {
						return e
					}
				}
			}
			total += len(b)
			if total > MaxArchive {
				return errors.New("restore journal exceeds state limit")
			}
			j.Entries = append(j.Entries, s)
		}
		// Verified archive for manual recovery; journal separately preserves exact permissions.
		old, e := Build(root, domain, version, now)
		if e != nil {
			return e
		}
		var nonce [8]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			return e
		}
		rel := restoreDir + "/import-backup-" + now.Format("20060102-150405.000000000") + "-" + hex.EncodeToString(nonce[:]) + ".tar.gz"
		if e = r.write(rel, old, 0600); e != nil {
			return e
		}
		snapshot = filepath.Join(root, rel)
		if e = saveJournal(r, j); e != nil {
			return e
		}
		fail := func(cause error) error {
			if e := rollbackJournal(r, &j, h); e != nil {
				return errors.Join(cause, e)
			}
			return fmt.Errorf("restore rolled back: %w", cause)
		}
		for _, s := range j.Entries {
			old, _, _, err := entryState(r, s)
			if err != nil || !old {
				return fail(errors.New("restore target changed before transaction write"))
			}
			// Raw archived daemon configuration is never published before
			// typed native validation. The host transaction installs only admitted
			// exact bytes; final backup journal verification covers these files too.
			if h.DeferDerived && (s.Name == "onyx-xray/config.json" || awgName.MatchString(s.Name)) {
				continue
			}
			p, _ := entryPath(s.Name)
			if e = r.writeOwned(p, plan.Files[s.Name], s.InstallMode, s.InstallOwner, s.Owner, !s.Exists); e != nil {
				return fail(e)
			}
		}
		if h.Reconcile != nil {
			if e = h.Reconcile(plan); e != nil {
				return fail(errors.New("restore validation or runtime reconciliation failed"))
			}
		}
		// Reconciliation must not silently alter installed file ownership/modes.
		for _, s := range j.Entries {
			_, installed, _, err := entryState(r, s)
			if err != nil || !installed {
				return fail(errors.New("restore reconciliation content or metadata conflict"))
			}
			if !s.Exists && s.Name == "onyx-xray/config.json" {
				p, _ := entryPath(s.Name)
				if err = r.validateNewXrayParent(p, s.InstallOwner); err != nil {
					return fail(err)
				}
			}
		}
		// Persist the committed phase before removing the journal. If the commit write
		// errors at rename/fsync, avoid assuming whether the marker reached disk.
		j.Committed = true
		if e = saveJournal(r, j); e != nil {
			return errors.New("restore commit uncertain; recover journal before serving")
		}
		if j.ExternalHooks {
			if e = h.OnCommitted(); e != nil {
				return errors.New("restore committed; external receipt not confirmed")
			}
		}
		if e = r.remove(restoreJournal); e != nil {
			return errors.New("restore committed; journal cleanup not confirmed")
		}
		return nil
	})
	return snapshot, err
}
