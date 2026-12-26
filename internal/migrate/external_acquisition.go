package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
	"golang.org/x/sys/unix"
)

// DirectAcquisitionReport describes only private offline staging. It is not
// an installation, a license decision, or permission to activate a release.
type DirectAcquisitionReport struct {
	Downloaded []string `json:"downloaded"`
	Reused     []string `json:"reused"`
}

// StageQualifiedDirectAssets stages only missing, signed, independently
// approved official publisher files in an explicit private temporary root.
// Locally built/qualified components must already be supplied separately.
// It neither activates an installer nor changes ProductionAllowed. The normal
// offline verifier must subsequently recheck the complete bundle and pins.
func StageQualifiedDirectAssets(ctx context.Context, stage string, signed update.SignedManifest, releaseKey ed25519.PublicKey, provenance, provenanceSig []byte, independentKey ed25519.PublicKey) (DirectAcquisitionReport, error) {
	transport := &http.Transport{
		Proxy: nil, DialContext: (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxResponseHeaderBytes: 64 << 10,
		DisableCompression: true, MaxIdleConns: 4, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second,
	}
	defer transport.CloseIdleConnections()
	return stageQualifiedDirect(ctx, stage, signed, releaseKey, provenance, provenanceSig, independentKey, transport)
}

func directRedirectAllowed(origin string, target *url.URL) bool {
	if target == nil || target.Scheme != "https" || target.User != nil || target.Opaque != "" || target.Fragment != "" || target.Port() != "" || len(target.String()) > 8192 {
		return false
	}
	host := strings.ToLower(target.Hostname())
	if origin == "github.com" {
		// Official GitHub release assets use time-limited HTTPS CDN URLs.
		// Never forward user headers or allow arbitrary redirect destinations.
		return host == "github.com" || host == "release-assets.githubusercontent.com" || host == "objects.githubusercontent.com"
	}
	return origin == "core.telegram.org" && host == origin
}

func stageQualifiedDirect(ctx context.Context, stage string, signed update.SignedManifest, releaseKey ed25519.PublicKey, raw, sig []byte, independentKey ed25519.PublicKey, rt http.RoundTripper) (DirectAcquisitionReport, error) {
	report := DirectAcquisitionReport{}
	if rt == nil || len(releaseKey) != ed25519.PublicKeySize || len(independentKey) != ed25519.PublicKeySize || bytes.Equal(releaseKey, independentKey) {
		return report, errors.New("private owned staging and distinct trusted keys required")
	}
	root, err := openDirectStageRoot(stage)
	if err != nil {
		return report, err
	}
	defer root.Close()
	manifest, id, err := signed.Verify(releaseKey)
	if err != nil {
		return report, err
	}
	if err = VerifyExternalAssetsQualification(raw, sig, independentKey, id, manifest); err != nil {
		return report, err
	}
	var q ExternalAssetsQualification
	if err = json.Unmarshal(raw, &q); err != nil {
		return report, err
	}
	by := map[string]update.Artifact{}
	for _, a := range manifest.Files {
		by[a.Path] = a
	}
	for _, o := range q.Artifacts {
		if o.Method != OfficialDirectDelivery {
			continue
		}
		if err = ctx.Err(); err != nil {
			return report, err
		}
		a := by[o.Path]
		// Qualification already checked the exact known URL and signed digest;
		// still keep this independent boundary immediately before networking.
		if a.Path == "" || ApprovedDirectExternalURLs()[a.Path] != o.OfficialURL || a.Size <= 0 {
			return report, errors.New("invalid direct acquisition identity")
		}
		parent, name, er := directStageDir(root, a.Path, true)
		if er != nil {
			return report, er
		}
		er = verifyStagedDirect(parent, name, a)
		if er == nil {
			// Confirm the checked inode is still the expected staged directory
			// before returning a successful cache-reuse result.
			er = verifyDirectStageBinding(root, a.Path, parent)
			parent.Close()
			if er != nil {
				return report, er
			}
			report.Reused = append(report.Reused, a.Path)
			continue
		}
		if !errors.Is(er, os.ErrNotExist) {
			parent.Close()
			return report, er
		}
		er = downloadDirect(ctx, o.OfficialURL, parent, name, a, rt)
		if er == nil {
			er = verifyDirectStageBinding(root, a.Path, parent)
		}
		parent.Close()
		if er != nil {
			return report, fmt.Errorf("direct asset %s: %w", a.Path, er)
		}
		report.Downloaded = append(report.Downloaded, a.Path)
	}
	current, er := openDirectStageRoot(stage)
	if er != nil {
		return report, errors.New("acquisition staging root changed")
	}
	same := sameDirectDirectory(root, current)
	current.Close()
	if !same {
		return report, errors.New("acquisition staging root changed")
	}
	return report, nil
}

// openDirectStageRoot is intentionally independent of os.TempDir/TMPDIR.
// A trusted owner plus a nofollow walk from / pins the actual private inode;
// sticky root-owned temporary bases are the only writable ancestor exception.
func openDirectStageRoot(stage string) (*os.File, error) {
	bad := errors.New("private temporary acquisition directory required")
	if !filepath.IsAbs(stage) || filepath.Clean(stage) != stage || strings.ContainsAny(stage, "\x00\\") {
		return nil, bad
	}
	base := ""
	for _, v := range []string{"/tmp", "/var/tmp"} {
		if strings.HasPrefix(stage, v+"/") {
			base = v
			break
		}
	}
	if base == "" {
		return nil, bad
	}
	euid := uint32(os.Geteuid())
	trusted := func(fd int, path string, descendant, final bool) bool {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return false
		}
		if descendant {
			if st.Uid != euid || st.Mode&0022 != 0 {
				return false
			}
		} else if st.Uid != 0 && st.Uid != euid {
			return false
		}
		if st.Mode&0022 != 0 && (path != base || st.Mode&unix.S_ISVTX == 0) {
			return false
		}
		if final && (st.Uid != euid || st.Mode&0077 != 0 || st.Mode&0700 != 0700) {
			return false
		}
		return true
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, bad
	}
	if !trusted(fd, "/", false, false) {
		unix.Close(fd)
		return nil, bad
	}
	p := ""
	for _, part := range strings.Split(strings.TrimPrefix(stage, "/"), "/") {
		p += "/" + part
		child, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, bad
		}
		fd = child
		if !trusted(fd, p, strings.HasPrefix(p, base+"/"), p == stage) {
			unix.Close(fd)
			return nil, bad
		}
	}
	return os.NewFile(uintptr(fd), "private acquisition root"), nil
}

func safeDirectPart(p string) bool {
	return p != "" && p != "." && p != ".." && !strings.ContainsAny(p, "/\\\x00")
}

// directStageDir walks, creates and opens child directories relative to the
// pinned root descriptor, never through an attacker-substitutable pathname.
func directStageDir(root *os.File, rel string, create bool) (*os.File, string, error) {
	parts := strings.Split(rel, "/")
	if len(parts) < 2 {
		return nil, "", errors.New("invalid direct path")
	}
	for _, p := range parts {
		if !safeDirectPart(p) {
			return nil, "", errors.New("invalid direct path")
		}
	}
	fd, e := unix.Openat(int(root.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, "", errors.New("unsafe acquisition directory")
	}
	for _, part := range parts[:len(parts)-1] {
		if create {
			if e = unix.Mkdirat(fd, part, 0700); e == nil {
				if e = unix.Fsync(fd); e != nil {
					unix.Close(fd)
					return nil, "", errors.New("cannot sync acquisition directory")
				}
			} else if !errors.Is(e, unix.EEXIST) {
				unix.Close(fd)
				return nil, "", errors.New("cannot create acquisition directory")
			}
		}
		child, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, "", errors.New("unsafe acquisition directory")
		}
		fd = child
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 || st.Mode&0700 != 0700 {
			unix.Close(fd)
			return nil, "", errors.New("unsafe acquisition directory owner or permissions")
		}
	}
	return os.NewFile(uintptr(fd), "private acquisition directory"), parts[len(parts)-1], nil
}

func sameDirectDirectory(a, b *os.File) bool {
	var x, y unix.Stat_t
	return unix.Fstat(int(a.Fd()), &x) == nil && unix.Fstat(int(b.Fd()), &y) == nil && x.Dev == y.Dev && x.Ino == y.Ino && x.Mode == y.Mode && x.Uid == y.Uid
}
func verifyDirectStageBinding(root *os.File, rel string, parent *os.File) error {
	current, _, e := directStageDir(root, rel, false)
	if e != nil {
		return errors.New("acquisition staged directory changed")
	}
	defer current.Close()
	if !sameDirectDirectory(parent, current) {
		return errors.New("acquisition staged directory changed")
	}
	return nil
}
func sameDirectFile(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
func verifyStagedDirect(dir *os.File, name string, a update.Artifact) error {
	if !safeDirectPart(name) {
		return errors.New("invalid acquisition target")
	}
	fd, e := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "acquisition asset")
	defer f.Close()
	var before, after, named unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07777 != a.Mode || before.Size != a.Size || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 {
		return errors.New("unsafe acquisition file owner, metadata or hardlink")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, a.Size+1))
	if e != nil || n != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return errors.New("existing acquisition file digest mismatch; refusing overwrite")
	}
	if unix.Fstat(fd, &after) != nil || unix.Fstatat(int(dir.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameDirectFile(&before, &after) || !sameDirectFile(&after, &named) {
		return errors.New("acquisition file changed during verification")
	}
	return nil
}

func downloadDirect(ctx context.Context, rawURL string, dir *os.File, target string, a update.Artifact, rt http.RoundTripper) error {
	u, err := url.Parse(rawURL)
	if err != nil || !directRedirectAllowed(u.Hostname(), u) || u.RawQuery != "" {
		return errors.New("invalid official download URL")
	}
	client := &http.Client{Transport: rt, Timeout: 3 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 4 || !directRedirectAllowed(u.Hostname(), req.URL) {
			return errors.New("unsafe direct asset redirect")
		}
		// Requests originate without authentication or cookies; remove any
		// inherited metadata on every redirect as defense in depth.
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		req.Header.Del("Referer")
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return errors.New("could not construct official download")
	}
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("official download failed (network, TLS, or redirect)")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.ContentLength >= 0 && resp.ContentLength != a.Size || resp.Header.Get("Content-Encoding") != "" {
		return errors.New("official download status, size or encoding mismatch")
	}
	if !safeDirectPart(target) {
		return errors.New("invalid acquisition target")
	}
	var random [16]byte
	if _, e := io.ReadFull(rand.Reader, random[:]); e != nil {
		return errors.New("cannot create acquisition temporary file")
	}
	tmp := ".onyx-acquire-" + hex.EncodeToString(random[:])
	dfd := int(dir.Fd())
	fd, e := unix.Openat(dfd, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return errors.New("cannot create acquisition temporary file")
	}
	f := os.NewFile(uintptr(fd), "acquisition temporary file")
	cleanup := true
	defer func() {
		if cleanup {
			_ = unix.Unlinkat(dfd, tmp, 0)
		}
	}()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, a.Size+1))
	if e != nil || n != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		f.Close()
		return errors.New("official download digest or body length mismatch")
	}
	if e = f.Chmod(os.FileMode(a.Mode)); e != nil {
		f.Close()
		return errors.New("cannot set acquisition file mode")
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return errors.New("cannot sync acquisition temporary file")
	}
	var before, named unix.Stat_t
	if unix.Fstat(fd, &before) != nil || unix.Fstatat(dfd, tmp, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameDirectFile(&before, &named) || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07777 != a.Mode || before.Size != a.Size || before.Uid != uint32(os.Geteuid()) || before.Nlink != 1 {
		f.Close()
		return errors.New("changed acquisition temporary file")
	}
	if e = f.Close(); e != nil {
		return errors.New("cannot close acquisition temporary file")
	}
	// Atomic no-replace publication relative to pinned same directory. Fail
	// closed on filesystems that cannot guarantee RENAME_NOREPLACE; never
	// use a portable rename fallback which could clobber a concurrent file.
	if e = unix.Renameat2(dfd, tmp, dfd, target, unix.RENAME_NOREPLACE); e != nil {
		return errors.New("official download target not exclusively created")
	}
	cleanup = false
	if e = unix.Fsync(dfd); e != nil {
		return errors.New("cannot sync acquisition publication")
	}
	return verifyStagedDirect(dir, target, a)
}
