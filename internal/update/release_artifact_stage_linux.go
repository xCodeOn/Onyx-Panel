package update

// Nondeploying exact artifact staging. A caller chooses changed manifest
// paths after the existing updater computes a plan. The stage directory is
// separately provisioned private local storage, never an installation root.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type IndexedArtifactStageReport struct {
	Downloaded int
	Reused     int
	Bytes      int64
}

func stagedArtifactOK(dir int, name string, b IndexBlob) (bool, error) {
	fd, e := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(e, unix.ENOENT) {
		return false, nil
	}
	if e != nil {
		return false, errors.New("staged artifact unsafe")
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	before, e := checkpointStat(dir, name, fd)
	if e != nil || before.Size != b.Size {
		return false, errors.New("staged artifact size or type mismatch")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, b.Size+1))
	after, se := checkpointStat(dir, name, fd)
	if e != nil || se != nil || n != b.Size || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim || hex.EncodeToString(h.Sum(nil)) != b.SHA256 {
		return false, errors.New("staged artifact digest mismatch")
	}
	return true, nil
}

func downloadArtifact(ctx context.Context, c *http.Client, dir int, path, name string, asset ReleaseIndexAsset) error {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if e != nil {
		return errors.New("invalid artifact request")
	}
	req.Header = releaseRequestHeaders()
	resp, e := c.Do(req)
	if e != nil {
		return errors.New("official artifact request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Uncompressed || (resp.Header.Get("Content-Encoding") != "" && resp.Header.Get("Content-Encoding") != "identity") ||
		resp.ContentLength < -1 || (resp.ContentLength >= 0 && resp.ContentLength != asset.Blob.Size) {
		return errors.New("artifact response rejected")
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	tmp := ".asset-" + hex.EncodeToString(nonce[:])
	fd, e := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer func() { f.Close(); unix.Unlinkat(dir, tmp, 0) }()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, asset.Blob.Size+1))
	if e != nil || n != asset.Blob.Size || hex.EncodeToString(h.Sum(nil)) != asset.Blob.SHA256 {
		return errors.New("artifact digest or length mismatch")
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if _, e = checkpointStat(dir, tmp, fd); e != nil || !checkpointDirUnchanged(path, dir) {
		return errors.New("artifact stage changed")
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	// Never overwrite, even if a concurrent process publishes exact bytes.
	if e = unix.Renameat2(dir, tmp, dir, name, unix.RENAME_NOREPLACE); e != nil {
		return errors.New("artifact stage publish refused")
	}
	if e = unix.Fsync(dir); e != nil {
		return e
	}
	if ok, e := stagedArtifactOK(dir, name, asset.Blob); e != nil || !ok || !checkpointDirUnchanged(path, dir) {
		return errors.New("artifact stage publication not verified")
	}
	return nil
}

func indexedArtifactName(b IndexBlob) string { return fmt.Sprintf("artifact-%s-%d", b.SHA256, b.Size) }

// Stage only an explicit subset of signed manifest paths. The verified index
// object is bound again to the exact manifest signature and qualification
// references; independent qualification itself remains the caller's separate
// requirement. No path, URL, file mode or executable is accepted from callers.
func stageIndexedArtifacts(ctx context.Context, c *http.Client, directory string, v VerifiedReleaseIndex, s SignedManifest, key ed25519.PublicKey, qualification, qualificationSig []byte, wanted []string) (IndexedArtifactStageReport, error) {
	var report IndexedArtifactStageReport
	m, assets, e := v.BindManifest(s, key, qualification, qualificationSig)
	if e != nil {
		return report, e
	}
	if len(wanted) == 0 || len(wanted) > len(m.Files) {
		return report, errors.New("invalid artifact selection")
	}
	byPath := map[string]Artifact{}
	for _, a := range m.Files {
		byPath[a.Path] = a
	}
	byName := map[string]ReleaseIndexAsset{}
	for _, a := range assets {
		byName[indexedArtifactName(a.Blob)] = a
	}
	names := []string{}
	pathsSeen := map[string]bool{}
	namesSeen := map[string]bool{}
	for _, p := range wanted {
		a, ok := byPath[p]
		if !ok || pathsSeen[p] {
			return report, errors.New("unknown or duplicate artifact selection")
		}
		pathsSeen[p] = true
		name := indexedArtifactName(IndexBlob{a.SHA256, a.Size})
		if !namesSeen[name] {
			names = append(names, name)
			namesSeen[name] = true
		}
	}
	dir, e := trustedCheckpointDir(directory)
	if e != nil {
		return report, e
	}
	defer unix.Close(dir)
	for _, name := range names {
		if e = ctx.Err(); e != nil {
			return report, e
		}
		asset := byName[name]
		if !asset.Blob.valid(0, maxArtifactBytes) || asset.URL != releaseIndexOrigin+v.index.Release.Version+"/"+name {
			return report, errors.New("invalid indexed artifact")
		}
		ok, e := stagedArtifactOK(dir, name, asset.Blob)
		if e != nil {
			return report, e
		}
		if ok {
			report.Reused++
			continue
		}
		if e = downloadArtifact(ctx, c, dir, directory, name, asset); e != nil {
			return report, e
		}
		report.Downloaded++
		report.Bytes += asset.Blob.Size
	}
	if !checkpointDirUnchanged(directory, dir) {
		return report, errors.New("artifact stage changed")
	}
	return report, nil
}

// StageIndexedArtifacts downloads content-addressed blobs into an existing
// private directory. It does not construct an installable release tree;
// the existing signed offline package verifier and production gate still apply.
// The caller must reverify index freshness/checkpoint and independent receipt
// before use, and supply a bounded overall context for the download operation.
func StageIndexedArtifacts(ctx context.Context, directory string, v VerifiedReleaseIndex, s SignedManifest, key ed25519.PublicKey, qualification, qualificationSig []byte, wanted []string) (IndexedArtifactStageReport, error) {
	rt := releaseHTTPTransport()
	defer rt.CloseIdleConnections()
	c := releaseMetadataClient(rt)
	c.Timeout = 3 * time.Minute
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	return stageIndexedArtifacts(ctx, c, directory, v, s, key, qualification, qualificationSig, wanted)
}
