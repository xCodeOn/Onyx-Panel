package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"golang.org/x/sys/unix"
)

// Open private output directory without following any symlink, including
// intermediate components. Only trusted owner/root ancestors are accepted;
// the real sticky /tmp and /var/tmp directories are the sole exceptions.
func bootstrapOutputDir(path string) (int, error) {
	bad := errors.New("output requires a private owned directory with trusted ancestors")
	if !acquisitionAbsPath(path) {
		return -1, bad
	}
	dir := filepath.Dir(path)
	if dir == "/" {
		return -1, bad
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, bad
	}
	okDir := func(f int, name string, last bool) bool {
		var st unix.Stat_t
		if unix.Fstat(f, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) {
			return false
		}
		if last {
			return st.Uid == uint32(os.Geteuid()) && st.Mode&0777 == 0700
		}
		return st.Mode&0022 == 0 || ((name == "/tmp" || name == "/var/tmp") && st.Mode&unix.S_ISVTX != 0 && st.Uid == 0)
	}
	if !okDir(fd, "/", false) {
		unix.Close(fd)
		return -1, bad
	}
	name := ""
	parts := strings.Split(strings.TrimPrefix(dir, "/"), "/")
	for j, part := range parts {
		name += "/" + part
		child, er := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if er != nil {
			return -1, bad
		}
		fd = child
		if !okDir(fd, name, j == len(parts)-1) {
			unix.Close(fd)
			return -1, bad
		}
	}
	return fd, nil
}

func writeBootstrapPrivate(path string, b []byte) error {
	d, e := bootstrapOutputDir(path)
	if e != nil {
		return e
	}
	defer unix.Close(d)
	name := filepath.Base(path)
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	tmp := ".bootstrap-" + hex.EncodeToString(nonce[:])
	fd, e := unix.Openat(d, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return errors.New("private temporary settings cannot be created")
	}
	f := os.NewFile(uintptr(fd), "private settings")
	defer unix.Unlinkat(d, tmp, 0)
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return errors.New("private settings write failed")
	}
	// The final name is published only after the complete file is durable.
	// Never replace a concurrently created file or symlink.
	if e = unix.Renameat2(d, tmp, d, name, unix.RENAME_NOREPLACE); e != nil {
		return errors.New("private output already exists or cannot be published")
	}
	if e = unix.Fsync(d); e != nil {
		return errors.New("private settings publication durability could not be confirmed")
	}
	return nil
}

// Password is supplied by stdin only, never command-line arguments or
// environment. Output is mode0600, not stdout, and contains only its hash.
func prepareBootstrap(args []string, stdin io.Reader) error {
	fs := flag.NewFlagSet("prepare-bootstrap-input", flag.ContinueOnError)
	domain := fs.String("domain", "", "panel domain")
	email := fs.String("email", "", "ACME contact email")
	mtHost := fs.String("mtproto-host", "", "optional public MTProto endpoint (default domain)")
	admin := fs.String("admin", "admin", "administrator name")
	tuic := fs.String("tuic-sha256", "", "independently verified TUIC core digest")
	rkey := fs.String("public-key", "", "independently trusted release public key")
	qkey := fs.String("qualification-key", "", "independently trusted qualification public key")
	output := fs.String("output", "", "new private JSON output (mode 0600)")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 || *domain == "" || *email == "" || *tuic == "" || *rkey == *qkey || !acquisitionAbsPath(*rkey) || !acquisitionAbsPath(*qkey) || !acquisitionAbsPath(*output) {
		return errors.New("missing or invalid private bootstrap arguments")
	}
	// Validate the destination before consuming a secret or performing scrypt.
	fd, e := bootstrapOutputDir(*output)
	if e != nil {
		return e
	}
	var st unix.Stat_t
	exists := unix.Fstatat(fd, filepath.Base(*output), &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT
	unix.Close(fd)
	if exists {
		return errors.New("private output already exists or cannot be checked")
	}
	r, e := readAcquisitionMetadata(*rkey, ed25519.PublicKeySize, true)
	if e != nil {
		return e
	}
	q, e := readAcquisitionMetadata(*qkey, ed25519.PublicKeySize, true)
	if e != nil {
		return e
	}
	password, e := io.ReadAll(io.LimitReader(stdin, 132))
	if e != nil || len(password) > 130 {
		return errors.New("invalid administrator password input")
	}
	defer clear(password)
	value := string(password)
	if strings.HasSuffix(value, "\n") {
		value = strings.TrimSuffix(strings.TrimSuffix(value, "\n"), "\r")
	}
	p := migrate.BootstrapPreparation{Domain: *domain, Email: *email, MTProtoHost: *mtHost, AdminName: *admin, TUICCoreSHA256: *tuic, ReleasePublicKey: ed25519.PublicKey(r), QualificationPublicKey: ed25519.PublicKey(q)}
	i, e := migrate.PrepareBootstrapInput(p, value)
	if e != nil {
		return e
	}
	b, e := json.Marshal(i)
	if e != nil {
		return e
	}
	defer clear(b)
	if e = writeBootstrapPrivate(*output, b); e != nil {
		return e
	}
	fmt.Fprintln(os.Stderr, "Private bootstrap settings prepared; no installation or production qualification performed.")
	return nil
}
