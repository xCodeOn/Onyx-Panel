package update

// Adapt an already verified private content-addressed stage to the existing
// transactional update engine. This helper never contacts a server or grants
// production authorization; an eventual controller must independently verify
// qualification and runtime permission before applying any release.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

type IndexedStageFetcher struct {
	directory string
	artifacts map[string]Artifact
}

func NewIndexedStageFetcher(directory string, v VerifiedReleaseIndex, s SignedManifest, key ed25519.PublicKey, qualification, qualificationSig []byte) (*IndexedStageFetcher, error) {
	m, _, e := v.BindManifest(s, key, qualification, qualificationSig)
	if e != nil {
		return nil, e
	}
	d, e := trustedCheckpointDir(directory)
	if e != nil {
		return nil, e
	}
	defer unix.Close(d)
	if !checkpointDirUnchanged(directory, d) {
		return nil, errors.New("artifact stage changed")
	}
	f := &IndexedStageFetcher{directory: directory, artifacts: make(map[string]Artifact, len(m.Files))}
	for _, a := range m.Files {
		f.artifacts[a.Path] = a
	}
	return f, nil
}

func (f *IndexedStageFetcher) Open(ctx context.Context, a Artifact) (io.ReadCloser, error) {
	if f == nil || f.artifacts[a.Path] != a || !validPath(a.Path) || !validHash(a.SHA256) || a.Size < 0 || a.Size > maxArtifactBytes {
		return nil, errors.New("artifact outside verified manifest")
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	d, e := trustedCheckpointDir(f.directory)
	if e != nil {
		return nil, e
	}
	defer unix.Close(d)
	name := indexedArtifactName(IndexBlob{a.SHA256, a.Size})
	fd, e := unix.Openat(d, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, errors.New("staged artifact unavailable")
	}
	fi := os.NewFile(uintptr(fd), "verified staged artifact")
	fail := func() (io.ReadCloser, error) {
		fi.Close()
		return nil, errors.New("staged artifact integrity or identity mismatch")
	}
	before, e := checkpointStat(d, name, fd)
	if e != nil || before.Size != a.Size {
		return fail()
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(fi, a.Size+1))
	after, se := checkpointStat(d, name, fd)
	if e != nil || se != nil || n != a.Size || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim || hex.EncodeToString(h.Sum(nil)) != a.SHA256 || !checkpointDirUnchanged(f.directory, d) {
		return fail()
	}
	if _, e = fi.Seek(0, io.SeekStart); e != nil {
		return fail()
	}
	if e = ctx.Err(); e != nil {
		fi.Close()
		return nil, e
	}
	// The existing engine verifies signed size/hash again during its own write.
	return fi, nil
}

// CurrentReleaseIdentity verifies the committed installed tree and returns
// its exact signed manifest identity for the index checkpoint. A pending
// journal is never interpreted as an installed release. The eventual caller
// must serialize this read with acceptance/apply under its installer lock.
func (e Engine) CurrentReleaseIdentity(ctx context.Context) (ReleaseIdentity, error) {
	var zero ReleaseIdentity
	if er := e.rootCheck(false); er != nil {
		return zero, er
	}
	check := func() error {
		if _, er := os.Lstat(filepath.Join(e.Root, journalName)); !errors.Is(er, os.ErrNotExist) {
			return errors.New("pending or inaccessible update journal")
		}
		return nil
	}
	if er := check(); er != nil {
		return zero, er
	}
	id, er := e.currentID()
	if er != nil {
		return zero, er
	}
	if id == "" {
		return zero, nil
	}
	v, er := e.verifiedTree(ctx, id)
	if er != nil {
		return zero, er
	}
	after, er := e.currentID()
	if er != nil || after != id {
		return zero, errors.New("active release changed during verification")
	}
	if er = check(); er != nil {
		return zero, er
	}
	return ReleaseIdentity{Version: v.manifest.Version, Sequence: v.manifest.Sequence, ManifestID: id}, nil
}
