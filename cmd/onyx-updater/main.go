// onyx-updater is an offline release tool and non-production transactional
// updater. Production migration remains disabled until full panel parity.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/app"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
	"golang.org/x/sys/unix"
)

func die(err error) { fmt.Fprintln(os.Stderr, "onyx-updater:", err); os.Exit(1) }
func printJSON(value any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}
func read(path string, n int) ([]byte, error) {
	if path == "" {
		return nil, errors.New("file path required")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, int64(n)+1))
	if e == nil && len(b) > n {
		e = errors.New("input file too large")
	}
	return b, e
}
func newFile(path string, bytes []byte, mode os.FileMode) error {
	if path == "" {
		return errors.New("output path required")
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if e != nil {
		return e
	}
	if _, e = f.Write(bytes); e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e == nil {
		e = c
	}
	if e != nil {
		os.Remove(path)
	}
	return e
}
func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	pub := fs.String("public", "", "new public key file (32 raw bytes)")
	priv := fs.String("private", "", "new private key file (64 raw bytes, 0600)")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 || *pub == "" || *priv == "" || *pub == *priv {
		return errors.New("distinct --public and --private required")
	}
	public, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	if e = newFile(*priv, key, 0600); e != nil {
		return e
	}
	if e = newFile(*pub, public, 0644); e != nil {
		os.Remove(*priv)
		return e
	}
	fmt.Fprintln(os.Stderr, "Keys generated. Keep private key offline; distribute public key separately.")
	return nil
}

type assignments map[string]string

func (a assignments) String() string { return "path=service" }
func (a assignments) Set(v string) error {
	p, s, ok := strings.Cut(v, "=")
	if !ok || p == "" || s == "" {
		return errors.New("service assignment path=service required")
	}
	if _, ok = a[p]; ok {
		return errors.New("duplicate service assignment")
	}
	a[p] = s
	return nil
}
func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	dir := fs.String("directory", "", "artifact files directory")
	version := fs.String("version", "", "release version")
	seq := fs.Uint64("sequence", 0, "monotonic release sequence")
	priv := fs.String("private", "", "offline private key file")
	out := fs.String("manifest", "", "new manifest path outside files directory")
	sig := fs.String("signature", "", "new signature path outside files directory")
	services := assignments{}
	fs.Var(services, "service", "associate artifact path with logical service (repeatable)")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 || *dir == "" || *out == "" || *sig == "" || *out == *sig {
		return errors.New("required sign arguments missing")
	}
	root, e := filepath.Abs(*dir)
	if e != nil {
		return e
	}
	// The signer must never accidentally place private keys or metadata into
	// the artifact directory. Require them to be outside the tree.
	for _, p := range []string{*priv, *out, *sig} {
		a, e := filepath.Abs(p)
		if e != nil {
			return e
		}
		r, e := filepath.Rel(root, a)
		if e != nil || r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) {
			return errors.New("key and output files must be outside artifacts")
		}
	}
	fi, e := os.Lstat(*priv)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("private signing key must be a regular private file")
	}
	key, e := read(*priv, ed25519.PrivateKeySize)
	if e != nil {
		return e
	}
	m := update.Manifest{Format: update.ManifestFormat, Version: *version, Sequence: *seq}
	e = filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return errors.New("artifact must be a regular file")
		}
		r, e := filepath.Rel(root, p)
		if e != nil {
			return e
		}
		r = filepath.ToSlash(r)
		fi, e := d.Info()
		if e != nil {
			return e
		}
		f, e := os.Open(p)
		if e != nil {
			return e
		}
		defer f.Close()
		hash := sha256.New()
		n, e := io.Copy(hash, f)
		if e != nil {
			return e
		}
		if n != fi.Size() {
			return errors.New("artifact changed during signing")
		}
		mode := uint32(0644)
		if fi.Mode().Perm()&0111 != 0 {
			mode = 0755
		} else if fi.Mode().Perm() == 0600 {
			mode = 0600
		}
		m.Files = append(m.Files, update.Artifact{Path: r, Size: n, SHA256: hex.EncodeToString(hash.Sum(nil)), Mode: mode, Service: services[r]})
		delete(services, r)
		return nil
	})
	if e != nil {
		return e
	}
	if len(services) != 0 {
		return errors.New("service assignment references missing artifact")
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	s, e := update.Sign(m, ed25519.PrivateKey(key))
	if e != nil {
		return e
	}
	if e = newFile(*out, s.Manifest, 0644); e != nil {
		return e
	}
	if e = newFile(*sig, s.Signature, 0644); e != nil {
		os.Remove(*out)
		return e
	}
	return nil
}

// NoopController is specifically for synthetic, isolated fixture activation.
// It must never be treated as evidence of actual systemd/VPN health.
type fixtureController struct{}

func (fixtureController) Validate(context.Context, string, []string) error { return nil }
func (fixtureController) Activate(context.Context, string, []string) error { return nil }
func (fixtureController) Health(context.Context, string, []string) error   { return nil }
func (fixtureController) Deactivate(context.Context, []string) error       { return nil }

func fixtureRoot(root string) error {
	// Require a unique directory in /tmp, not /tmp itself, and an explicit
	// fixture marker contributed by the caller. This is a protection against
	// mixing the preview and real installation, not an OS sandbox.
	if filepath.Clean(root) != root || !strings.HasPrefix(root, "/tmp/") || root == "/tmp/" {
		return errors.New("fixture root must be an isolated /tmp directory")
	}
	resolved, e := filepath.EvalSymlinks(root)
	if e != nil || resolved != root {
		return errors.New("fixture root may not use symlinks")
	}
	fi, e := os.Lstat(root)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("fixture root must be an existing private directory")
	}
	fi, e = os.Lstat(filepath.Join(root, ".onyx-fixture"))
	if e != nil || !fi.Mode().IsRegular() {
		return errors.New("missing .onyx-fixture marker")
	}
	return nil
}
func releaseAction(ctx context.Context, action string, args []string) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	root := fs.String("root", "", "release root")
	pkg := fs.String("package", "", "directory containing manifest.json, manifest.sig, files/")
	public := fs.String("public-key", "", "separately trusted public key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *root == "" || *public == "" {
		return errors.New("required --root and --public-key arguments missing")
	}
	key, err := read(*public, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	if len(key) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key")
	}
	engine := update.Engine{Root: *root, PublicKey: ed25519.PublicKey(key)}
	if action == "apply" || action == "recover" {
		return errors.New("production migration locked pending verified Go parity; use plan or isolated fixture commands")
	}
	if action == "apply-fixture" || action == "recover-fixture" {
		if err = fixtureRoot(*root); err != nil {
			return err
		}
		engine.Controller = fixtureController{}
	}
	if action == "recover-fixture" {
		return engine.Recover(ctx)
	}
	if *pkg == "" {
		return errors.New("--package required")
	}
	signed := update.SignedManifest{}
	if signed.Manifest, err = read(filepath.Join(*pkg, "manifest.json"), 1<<20); err != nil {
		return err
	}
	if signed.Signature, err = read(filepath.Join(*pkg, "manifest.sig"), ed25519.SignatureSize); err != nil {
		return err
	}
	engine.Fetcher = update.DirectoryFetcher{Directory: filepath.Join(*pkg, "files")}
	if action == "plan" {
		p, e := engine.Plan(ctx, signed)
		if e != nil {
			return e
		}
		return printJSON(p)
	}
	engine.Progress = func(e update.Event) {
		if e.Path != "" {
			fmt.Fprintf(os.Stderr, "  %s %s (%d B)\n", e.Phase, e.Path, e.Bytes)
		} else {
			fmt.Fprintln(os.Stderr, " ", e.Phase)
		}
	}
	p, err := engine.Apply(ctx, signed)
	if err != nil {
		return err
	}
	return printJSON(p)
}
func legacy(ctx context.Context, action string, args []string) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	prefix := fs.String("prefix", "", "absolute legacy tree path")
	dest := fs.String("destination", "", "new isolated destination")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if *prefix == "" || fs.NArg() != 0 {
		return errors.New("--prefix required")
	}
	switch action {
	case "inspect-legacy":
		r, e := update.InspectLegacy(*prefix)
		if e != nil {
			return e
		}
		return printJSON(r)
	case "snapshot-fixture":
		if e := fixtureRoot(*prefix); e != nil {
			return e
		}
		if !strings.HasPrefix(*dest, "/tmp/") {
			return errors.New("fixture backup must be within /tmp")
		}
		return update.SnapshotLegacyFixture(ctx, *prefix, *dest)
	case "restore-fixture":
		if !strings.HasPrefix(*prefix, "/tmp/") || !strings.HasPrefix(*dest, "/tmp/") {
			return errors.New("fixture restore paths must be within /tmp")
		}
		return update.RestoreLegacyFixture(ctx, *prefix, *dest)
	}
	return errors.New("unsupported action")
}
func readMetadata(path string, max int) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("absolute metadata path required")
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil || parent != filepath.Dir(path) {
		return nil, errors.New("unsafe metadata parent")
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("metadata must be regular non-symlink file")
	}
	return read(path, max)
}
func installPreview(ctx context.Context, action string, args []string) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	prefix := fs.String("prefix", "/", "absolute installation root (non-root fixture must be private under /tmp)")
	pkg := fs.String("package", "", "offline release directory")
	pub := fs.String("public-key", "", "independent release public key")
	qual := fs.String("qualification", "", "canonical independent qualification JSON")
	qsig := fs.String("qualification-signature", "", "detached qualification signature")
	qkey := fs.String("qualification-key", "", "independent qualification public key")
	backup := fs.String("backup", "", "explicit old Onyx archive to inspect without extraction")
	expect := fs.String("expect", "", "optional expected handoff mode")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected install preview argument")
	}
	if action == "preflight" {
		r, err := migrate.Discover(ctx, migrate.DiscoveryOptions{Root: *prefix})
		if err != nil {
			return err
		}
		if *backup != "" {
			b, err := migrate.InspectBackup(*backup)
			if err != nil {
				return err
			}
			return printJSON(struct {
				Host   migrate.Discovery    `json:"host"`
				Backup migrate.BackupReport `json:"backup"`
			}{r, b})
		}
		return printJSON(r)
	}
	if *pkg == "" || *pub == "" {
		return errors.New("signed offline package and independent public key required")
	}
	raw, err := readMetadata(filepath.Join(*pkg, "manifest.json"), 1<<20)
	if err != nil {
		return err
	}
	sig, err := readMetadata(filepath.Join(*pkg, "manifest.sig"), ed25519.SignatureSize)
	if err != nil {
		return err
	}
	key, err := readMetadata(*pub, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	req := migrate.HandoffRequest{Discovery: migrate.DiscoveryOptions{Root: *prefix}, Release: update.SignedManifest{Manifest: raw, Signature: sig}, ReleaseKey: ed25519.PublicKey(key), OldBackup: *backup}
	if *qual != "" || *qsig != "" || *qkey != "" {
		if *qual == "" || *qsig == "" || *qkey == "" {
			return errors.New("qualification manifest, signature and independent key must be supplied together")
		}
		q, err := readMetadata(*qual, 64<<10)
		if err != nil {
			return err
		}
		s, err := readMetadata(*qsig, ed25519.SignatureSize)
		if err != nil {
			return err
		}
		k, err := readMetadata(*qkey, ed25519.PublicKeySize)
		if err != nil {
			return err
		}
		req.Qualification = &migrate.SignedManifest{Manifest: q, Signature: s}
		req.QualificationKey = ed25519.PublicKey(k)
	}
	plan, err := migrate.PlanHandoff(ctx, req)
	if err != nil {
		return err
	}
	if *expect != "" && plan.Mode != *expect {
		return errors.New("discovered installation does not match requested handoff mode")
	}
	return printJSON(plan)
}

// Only acquire-direct uses this reader. The older install-preview input
// contract remains untouched. Trust paths are explicit operator-supplied
// inputs, never downloaded from the package or resolved from environment.
func acquisitionAbsPath(p string) bool {
	return p != "" && p != "/" && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\\")
}
func acquisitionWithin(root, path string) bool {
	rel, e := filepath.Rel(root, path)
	return e == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
func validateAcquisitionInputs(pkg, stage, pub, qkey string) error {
	for _, p := range []string{pkg, stage, pub, qkey} {
		if !acquisitionAbsPath(p) {
			return errors.New("absolute canonical acquisition inputs required")
		}
	}
	if pub == qkey || acquisitionWithin(pkg, pub) || acquisitionWithin(pkg, qkey) || acquisitionWithin(stage, pub) || acquisitionWithin(stage, qkey) {
		return errors.New("distinct trusted public keys must be outside package and staging trees")
	}
	return nil
}

// Follow no symbolic ancestor or final link. Accept only root/effective-UID
// ownership; only the real sticky /tmp or /var/tmp bases may be writable by
// other users. Explicit private files cannot be substituted via a writable
// untrusted package parent, or replaced by a FIFO between check and open.
func readAcquisitionMetadata(path string, max int, exact bool) ([]byte, error) {
	bad := errors.New("unsafe acquisition metadata or public key")
	if !acquisitionAbsPath(path) || max <= 0 {
		return nil, bad
	}
	euid := uint32(os.Geteuid())
	dirOK := func(fd int, p string) bool {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || (st.Uid != 0 && st.Uid != euid) {
			return false
		}
		return st.Mode&0022 == 0 || ((p == "/tmp" || p == "/var/tmp") && st.Mode&unix.S_ISVTX != 0)
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, bad
	}
	if !dirOK(fd, "/") {
		unix.Close(fd)
		return nil, bad
	}
	p := ""
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for _, part := range parts[:len(parts)-1] {
		p += "/" + part
		child, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, bad
		}
		fd = child
		if !dirOK(fd, p) {
			unix.Close(fd)
			return nil, bad
		}
	}
	defer unix.Close(fd)
	name := parts[len(parts)-1]
	fno, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, bad
	}
	f := os.NewFile(uintptr(fno), "acquisition input")
	defer f.Close()
	var before, after, named unix.Stat_t
	if unix.Fstat(fno, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07022 != 0 || (before.Uid != 0 && before.Uid != euid) || before.Nlink != 1 || before.Size <= 0 || before.Size > int64(max) || (exact && before.Size != int64(max)) {
		return nil, bad
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	same := func(a, b *unix.Stat_t) bool {
		return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
	}
	if e != nil || len(b) > max || int64(len(b)) != before.Size || unix.Fstat(fno, &after) != nil || unix.Fstatat(fd, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !same(&before, &after) || !same(&after, &named) {
		return nil, bad
	}
	return b, nil
}

// acquireDirect is deliberately an offline-package preparation action. It
// has no installation root argument and cannot start services or grant a
// production permit. All nonpublisher assets are supplied independently.
func acquireDirect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("acquire-direct", flag.ContinueOnError)
	pkg := fs.String("package", "", "signed package metadata directory")
	stage := fs.String("stage", "", "existing private temporary files directory")
	pub := fs.String("public-key", "", "separately trusted release public key")
	qkey := fs.String("qualification-key", "", "distinct trusted independent qualification key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *pkg == "" || *stage == "" || *pub == "" || *qkey == "" {
		return errors.New("signed metadata, private staging and both trusted keys required")
	}
	if err := validateAcquisitionInputs(*pkg, *stage, *pub, *qkey); err != nil {
		return err
	}
	manifest, err := readAcquisitionMetadata(filepath.Join(*pkg, "manifest.json"), 1<<20, false)
	if err != nil {
		return err
	}
	signature, err := readAcquisitionMetadata(filepath.Join(*pkg, "manifest.sig"), ed25519.SignatureSize, true)
	if err != nil {
		return err
	}
	key, err := readAcquisitionMetadata(*pub, ed25519.PublicKeySize, true)
	if err != nil {
		return err
	}
	qual, err := readAcquisitionMetadata(filepath.Join(*pkg, migrate.ExternalProvenanceFile), 128<<10, false)
	if err != nil {
		return err
	}
	qsignature, err := readAcquisitionMetadata(filepath.Join(*pkg, migrate.ExternalProvenanceSignature), ed25519.SignatureSize, true)
	if err != nil {
		return err
	}
	independent, err := readAcquisitionMetadata(*qkey, ed25519.PublicKeySize, true)
	if err != nil {
		return err
	}
	report, err := migrate.StageQualifiedDirectAssets(ctx, *stage, update.SignedManifest{Manifest: manifest, Signature: signature}, ed25519.PublicKey(key), qual, qsignature, ed25519.PublicKey(independent))
	if err != nil {
		return err
	}
	return printJSON(report)
}

func runQueuedJob(ctx context.Context, action string, args []string) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	prefix := fs.String("prefix", "/", "private fixture installation prefix")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected worker arguments")
	}
	if action == "run-job" {
		if *prefix != "/" {
			return errors.New("qualified updater requires fixed root prefix")
		}
		var receipt update.WorkerReceipt
		var e error
		if migrate.OperatorTrialBuild() && !migrate.ProductionAllowed() {
			receipt, e = migrate.RunOperatorUpdateJob(ctx)
		} else {
			receipt, e = migrate.RunQualifiedUpdateJob(ctx)
		}
		if e != nil {
			return e
		}
		return printJSON(receipt)
	}
	if err := fixtureRoot(*prefix); err != nil {
		return err
	}
	under := func(p string) string { return filepath.Join(*prefix, strings.TrimPrefix(p, "/")) }
	pub, err := readMetadata(under(migrate.ReleasePublicKeyPath), ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	engine := update.Engine{Root: under("/opt/onyx-next"), PublicKey: ed25519.PublicKey(pub), Controller: fixtureController{}}
	worker := update.JobWorker{Engine: engine, JobFile: under(migrate.NativeUpdateJobPath), ReceiptFile: under(migrate.NativeUpdateReceiptPath), PackagesDir: under(migrate.UpdatePackagesPath), FixtureRoot: *prefix}
	receipt, err := worker.RunFixture(ctx)
	if err != nil {
		return err
	}
	return printJSON(receipt)
}

func bootstrapPreview(args []string) error {
	fs := flag.NewFlagSet("bootstrap-plan", flag.ContinueOnError)
	input := fs.String("input", "", "private JSON containing explicitly supplied installation material")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *input == "" {
		return errors.New("private --input file required")
	}
	fi, err := os.Lstat(*input)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("bootstrap input must be a private regular file")
	}
	raw, err := readMetadata(*input, 64<<10)
	if err != nil {
		return err
	}
	// Flat bootstrap object: reject duplicate case-insensitive keys before
	// unmarshalling, avoiding ambiguous private input representations.
	check := json.NewDecoder(strings.NewReader(string(raw)))
	t, err := check.Token()
	if err != nil || t != json.Delim('{') {
		return errors.New("invalid private bootstrap input")
	}
	seen := map[string]bool{}
	for check.More() {
		token, e := check.Token()
		k, ok := token.(string)
		if e != nil || !ok || seen[strings.ToLower(k)] {
			return errors.New("duplicate/invalid bootstrap input field")
		}
		seen[strings.ToLower(k)] = true
		var field json.RawMessage
		if e = check.Decode(&field); e != nil {
			return errors.New("invalid private bootstrap field")
		}
	}
	if t, err = check.Token(); err != nil || t != json.Delim('}') {
		return errors.New("invalid private bootstrap input")
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	var in migrate.BootstrapInput
	if err = decoder.Decode(&in); err != nil {
		return errors.New("invalid private bootstrap input")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("trailing bootstrap input data")
	}
	plan, err := migrate.RenderBootstrap(in)
	if err != nil {
		return err
	}
	return printJSON(plan)
}

func liveMigration(ctx context.Context, action string, args []string) error {
	if !migrate.ProductionAllowed() {
		return migrate.ErrProductionLocked
	}
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	pkg := fs.String("package", "", "trusted local package")
	key := fs.String("public-key", "", "independent release key")
	q := fs.String("qualification", "", "production qualification")
	sig := fs.String("qualification-signature", "", "detached qualification signature")
	qkey := fs.String("qualification-key", "", "independent qualification key")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected migration arguments")
	}
	report, e := migrate.RunLocalQualifiedMigration(ctx, *pkg, *key, *q, *sig, *qkey, action == "recover-migration")
	if e != nil {
		return e
	}
	if action == "recover-migration" {
		return printJSON(map[string]bool{"recovery_complete": true})
	}
	return printJSON(report)
}

func liveFreshInstall(ctx context.Context, action string, args []string) error {
	if !migrate.ProductionAllowed() {
		return migrate.ErrProductionLocked
	}
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	pkg := fs.String("package", "", "trusted offline bundle")
	input := fs.String("bootstrap-input", "", "root-owned private bootstrap settings")
	key := fs.String("public-key", "", "independent release key")
	q := fs.String("qualification", "", "production qualification")
	sig := fs.String("qualification-signature", "", "detached qualification signature")
	qkey := fs.String("qualification-key", "", "independent qualification key")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected fresh installer arguments")
	}
	report, e := migrate.RunLocalQualifiedFreshInstall(ctx, *pkg, *input, *key, *q, *sig, *qkey, action == "recover-fresh")
	if e != nil {
		return e
	}
	if action == "recover-fresh" {
		return printJSON(map[string]bool{"recovery_complete": true})
	}
	return printJSON(report)
}

func runComponentJob(ctx context.Context, args []string) error {
	// Only the exact bootstrap unit invocation and fixed root are accepted.
	if len(args) != 2 || args[0] != "--prefix" || args[1] != "/" {
		return errors.New("invalid component worker arguments")
	}
	return app.RunQualifiedComponentJob(ctx)
}

func main() {
	if len(os.Args) < 2 {
		die(errors.New("usage: onyx-updater keygen|sign|plan|preflight|install-plan|acquire-direct|prepare-bootstrap-input|prepare-remote-update|seed-remote-index|inspect-legacy|apply-fixture|recover-fixture|snapshot-fixture|restore-fixture [options]"))
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var err error
	switch action := os.Args[1]; action {
	case "keygen":
		err = keygen(os.Args[2:])
	case "sign":
		err = sign(os.Args[2:])
	case "plan", "apply", "recover", "apply-fixture", "recover-fixture":
		err = releaseAction(ctx, action, os.Args[2:])
	case "install-fresh", "recover-fresh":
		err = liveFreshInstall(ctx, action, os.Args[2:])
	case "migrate-release", "recover-migration":
		err = liveMigration(ctx, action, os.Args[2:])
	case "bootstrap-plan":
		err = bootstrapPreview(os.Args[2:])
	case "prepare-bootstrap-input":
		err = prepareBootstrap(os.Args[2:], os.Stdin)
	case "operator-update-ack", "operator-prepare-update":
		err = operatorUpdateAction(ctx, action, os.Args[2:])
	case "operator-migration-ack", "operator-migration-check", "operator-prepare-migration", "operator-migrate", "operator-recover-migration":
		err = operatorMigrationAction(ctx, action, os.Args[2:])
	case "prepare-remote-update", "seed-remote-index":
		if len(os.Args) != 2 {
			err = errors.New("unexpected catalog preparation arguments")
			break
		}
		var report migrate.RemoteUpdatePreparation
		report, err = migrate.RunQualifiedRemoteUpdatePrepare(ctx, action == "seed-remote-index")
		if err == nil {
			err = printJSON(report)
		}
	case "run-component-job":
		err = runComponentJob(ctx, os.Args[2:])
	case "run-job", "run-job-fixture":
		err = runQueuedJob(ctx, action, os.Args[2:])
	case "preflight", "install-plan":
		err = installPreview(ctx, action, os.Args[2:])
	case "acquire-direct":
		err = acquireDirect(ctx, os.Args[2:])
	case "inspect-legacy", "snapshot-fixture", "restore-fixture":
		err = legacy(ctx, action, os.Args[2:])
	default:
		err = errors.New("unknown action")
	}
	if err != nil {
		die(err)
	}
}
