package update

// Nondeploying local package materialization for the existing signed offline
// update catalog/worker. The caller must independently verify qualification,
// re-compute the actual Engine plan and hold its qualified installer lock.
// This helper cannot authorize installation or change any service.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type IndexedLocalPackage struct {
	Directory    string
	ArtifactsDir string
	ReleaseID    string
	ChangedFiles int
	Bytes        int64
}

func validateMaterializationPlan(m Manifest, id string, p Plan, f *IndexedStageFetcher) error {
	if p.NoOp || p.ReleaseID != id || p.To != m.Version || f == nil || len(f.artifacts) != len(m.Files) {
		return errors.New("invalid materialization plan identity")
	}
	expected := make(map[string]Artifact, len(m.Files))
	for _, a := range m.Files {
		expected[a.Path] = a
		if f.artifacts[a.Path] != a {
			return errors.New("stage fetcher manifest differs")
		}
	}
	seen := make(map[string]bool, len(m.Files))
	var bytes int64
	for _, a := range p.Download {
		if a.Path == "" || seen[a.Path] || expected[a.Path] != a {
			return errors.New("invalid changed artifact plan")
		}
		seen[a.Path] = true
		bytes += a.Size
	}
	for _, a := range p.Reuse {
		if a.Path == "" || seen[a.Path] || expected[a.Path] != a {
			return errors.New("invalid reused artifact plan")
		}
		seen[a.Path] = true
	}
	if len(seen) != len(expected) || bytes != p.DownloadBytes {
		return errors.New("incomplete or inconsistent materialization plan")
	}
	return nil
}

// Descend from a private trusted directory descriptor. Every newly created
// directory is synchronized before copying an artifact into it.
func packageSubdir(root int, parts []string) (int, error) {
	fd, e := unix.Dup(root)
	if e != nil {
		return -1, e
	}
	unix.CloseOnExec(fd)
	for _, part := range parts {
		e = unix.Mkdirat(fd, part, 0700)
		if e == nil {
			if e = unix.Fsync(fd); e != nil {
				unix.Close(fd)
				return -1, e
			}
		} else if !errors.Is(e, unix.EEXIST) {
			unix.Close(fd)
			return -1, e
		}
		child, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return -1, e
		}
		fd = child
		var st unix.Stat_t
		if e = unix.Fstat(fd, &st); e != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
			unix.Close(fd)
			return -1, errors.New("unsafe package subdirectory")
		}
	}
	return fd, nil
}

func packageWriteBlob(dir int, name string, reader io.Reader, b IndexBlob, mode uint32) error {
	fd, e := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "private package artifact")
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(reader, b.Size+1))
	if e != nil || n != b.Size || hex.EncodeToString(h.Sum(nil)) != b.SHA256 {
		return errors.New("materialized artifact digest mismatch")
	}
	if e = f.Chmod(os.FileMode(mode)); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	var st, named unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != mode || st.Size != b.Size || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 ||
		unix.Fstatat(dir, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Dev != named.Dev || st.Ino != named.Ino || st.Mode != named.Mode || st.Size != named.Size || st.Ctim != named.Ctim || st.Mtim != named.Mtim {
		return errors.New("materialized artifact changed")
	}
	return unix.Fsync(dir)
}

// Cleanup is descriptor-relative and restricted to a just-created temporary
// package tree. No symbolic link is traversed.
func cleanupPackageTree(parent int, name string) {
	fd, e := unix.Openat(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return
	}
	f := os.NewFile(uintptr(fd), "private package cleanup")
	entries, e := f.ReadDir(-1)
	if e == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				cleanupPackageTree(fd, ent.Name())
			} else {
				_ = unix.Unlinkat(fd, ent.Name(), 0)
			}
		}
	}
	f.Close()
	_ = unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
}

// MaterializeIndexedLocalPackage creates a private, content-verified offline
// package containing complete signed metadata and only the plan's changed
// files. It publishes the fully synchronized directory by atomic no-replace
// rename into packagesRoot, never executes a payload. Both roots must exist,
// be distinct private trusted directories on the same filesystem, with work
// strictly outside the visible package catalog. A duplicate target refuses
// rather than silently accepting or replacing old staging contents.
func MaterializeIndexedLocalPackage(ctx context.Context, workRoot, packagesRoot string, v VerifiedReleaseIndex, signedIndex SignedReleaseIndex, indexKey ed25519.PublicKey, now time.Time, s SignedManifest, key ed25519.PublicKey, qualification, qualificationSig []byte, p Plan, f *IndexedStageFetcher) (IndexedLocalPackage, error) {
	var zero IndexedLocalPackage
	verified, e := signedIndex.Verify(indexKey, now, IndexCheckpoint{})
	if e != nil || verified != v {
		return zero, errors.New("materialized index identity differs")
	}
	m, _, e := v.BindManifest(s, key, qualification, qualificationSig)
	if e != nil {
		return zero, e
	}
	id := v.index.Release.ManifestID
	target, e := IndexedPackageDirectoryName(v)
	if e != nil {
		return zero, e
	}
	if len(qualification) > 64<<10 {
		return zero, errors.New("qualification exceeds local catalog limit")
	}
	if e = validateMaterializationPlan(m, id, p, f); e != nil {
		return zero, e
	}
	if workRoot == packagesRoot || childOf(workRoot, packagesRoot) || childOf(packagesRoot, workRoot) {
		return zero, errors.New("work and package roots must be separate")
	}
	work, e := trustedCheckpointDir(workRoot)
	if e != nil {
		return zero, e
	}
	defer unix.Close(work)
	packages, e := trustedCheckpointDir(packagesRoot)
	if e != nil {
		return zero, e
	}
	defer unix.Close(packages)
	var ws, ps unix.Stat_t
	if unix.Fstat(work, &ws) != nil || unix.Fstat(packages, &ps) != nil || ws.Dev != ps.Dev || ws.Ino == ps.Ino {
		return zero, errors.New("package roots must be separate on same filesystem")
	}
	var existing unix.Stat_t
	if e = unix.Fstatat(packages, target, &existing, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
		return zero, errors.New("package target exists or unavailable")
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return zero, e
	}
	name := ".package-" + hex.EncodeToString(nonce[:])
	if e = unix.Mkdirat(work, name, 0700); e != nil {
		return zero, e
	}
	published := false
	defer func() {
		if !published {
			cleanupPackageTree(work, name)
		}
	}()
	if e = unix.Fsync(work); e != nil {
		return zero, e
	}
	d, e := unix.Openat(work, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return zero, e
	}
	defer unix.Close(d)
	refs, e := v.MetadataAssets()
	if e != nil {
		return zero, e
	}
	for n, raw := range [][]byte{s.Manifest, s.Signature, qualification, qualificationSig} {
		if e = ctx.Err(); e != nil {
			return zero, e
		}
		filenames := []string{"manifest.json", "manifest.sig", "qualification.json", "qualification.sig"}
		if e = packageWriteBlob(d, filenames[n], bytes.NewReader(raw), refs[n].Blob, 0600); e != nil {
			return zero, e
		}
	}
	// Preserve the exact signed index for future worker re-verification of
	// freshness and highest accepted checkpoint. The reserved directory prefix
	// identifies these mandatory sidecars; offline operator packages differ.
	for n, raw := range [][]byte{signedIndex.Index, signedIndex.Signature} {
		h := sha256.Sum256(raw)
		filename := []string{"release-index.json", "release-index.sig"}[n]
		if e = packageWriteBlob(d, filename, bytes.NewReader(raw), IndexBlob{hex.EncodeToString(h[:]), int64(len(raw))}, 0600); e != nil {
			return zero, e
		}
	}
	files, e := packageSubdir(d, []string{"files"})
	if e != nil {
		return zero, e
	}
	defer unix.Close(files)
	for _, a := range p.Download {
		if e = ctx.Err(); e != nil {
			return zero, e
		}
		parts := strings.Split(a.Path, "/")
		parent, e := packageSubdir(files, parts[:len(parts)-1])
		if e != nil {
			return zero, e
		}
		r, e := f.Open(ctx, a)
		if e != nil {
			unix.Close(parent)
			return zero, e
		}
		e = packageWriteBlob(parent, parts[len(parts)-1], r, IndexBlob{a.SHA256, a.Size}, a.Mode)
		ce := r.Close()
		unix.Close(parent)
		if e != nil {
			return zero, e
		}
		if ce != nil {
			return zero, ce
		}
	}
	if e = unix.Fsync(files); e != nil {
		return zero, e
	}
	if e = unix.Fsync(d); e != nil {
		return zero, e
	}
	if e = ctx.Err(); e != nil {
		return zero, e
	}
	if !checkpointDirUnchanged(workRoot, work) || !checkpointDirUnchanged(packagesRoot, packages) {
		return zero, errors.New("package roots changed")
	}
	if e = unix.Renameat2(work, name, packages, target, unix.RENAME_NOREPLACE); e != nil {
		return zero, errors.New("package publication refused")
	}
	published = true
	if e = unix.Fsync(packages); e != nil {
		return zero, e
	}
	if e = unix.Fsync(work); e != nil {
		return zero, e
	}
	var final, actual unix.Stat_t
	if !checkpointDirUnchanged(packagesRoot, packages) || unix.Fstat(d, &actual) != nil || unix.Fstatat(packages, target, &final, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		final.Ino != actual.Ino || final.Dev != actual.Dev || final.Mode != actual.Mode {
		return zero, errors.New("published package identity changed")
	}
	output := filepath.Join(packagesRoot, target)
	return IndexedLocalPackage{Directory: output, ArtifactsDir: filepath.Join(output, "files"), ReleaseID: id, ChangedFiles: len(p.Download), Bytes: p.DownloadBytes}, nil
}

// IndexedPackageDirectoryName binds an immutable package to both exact
// manifest and index generation. Renewed index metadata for a still-current
// manifest can coexist, and stale generations remain identifiable.
func IndexedPackageDirectoryName(v VerifiedReleaseIndex) (string, error) {
	if !validHash(v.id) || !validIdentity(v.index.Release) || v.index.Generation == 0 {
		return "", errors.New("unverified release index")
	}
	return fmt.Sprintf("indexed-%s-g%020d", v.index.Release.ManifestID, v.index.Generation), nil
}
