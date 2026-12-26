package migrate

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

type freshPayload struct {
	Target, Staged, Owner, Group, Digest string
	Mode                                 uint32
	Size                                 int64
}

const maxFreshMember = 128 << 20

func safeMember(s string) bool {
	return s != "" && !filepath.IsAbs(s) && filepath.ToSlash(filepath.Clean(s)) == s && s != ".." && !strings.HasPrefix(s, "../") && !strings.ContainsAny(s, "\\\x00\r\n")
}
func extractMember(ctx context.Context, r io.Reader, path string, size int64) (freshPayload, error) {
	var p freshPayload
	if size <= 0 || size > maxFreshMember {
		return p, errors.New("fresh core member outside bounded size")
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return p, e
	}
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(f, h), &contextLegacyReader{ctx: ctx, r: io.LimitReader(r, size+1)})
	if e == nil && n != size {
		e = errors.New("fresh core size mismatch")
	}
	if e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e == nil {
		e = c
	}
	if e != nil {
		os.Remove(path)
		return p, e
	}
	return freshPayload{Staged: path, Digest: hex.EncodeToString(h.Sum(nil)), Size: n}, nil
}
func stageArchiveMembers(ctx context.Context, source update.DirectoryFetcher, a update.Artifact, pin CoreAsset, stage string) ([]freshPayload, error) {
	r, e := source.Open(ctx, a)
	if e != nil {
		return nil, e
	}
	defer r.Close()
	want := map[string]string{pin.ArchiveMember: pin.TargetPath}
	for _, name := range pin.AdditionalMembers {
		if !safeMember(name) || filepath.Base(name) != name {
			return nil, errors.New("invalid extra core archive member")
		}
		want[name] = filepath.Join(filepath.Dir(pin.TargetPath), name)
	}
	results := []freshPayload{}
	seen := map[string]bool{}
	add := func(name string, rd io.Reader, size int64) error {
		if seen[name] {
			return errors.New("duplicate core archive member")
		}
		seen[name] = true
		target, ok := want[name]
		if !ok {
			return nil
		}
		dst := filepath.Join(stage, "core-"+filepath.Base(target))
		p, e := extractMember(ctx, rd, dst, size)
		if e != nil {
			return e
		}
		p.Target = target
		p.Owner = pin.Owner
		p.Group = pin.Group
		p.Mode = pin.InstallMode
		if name != pin.ArchiveMember {
			p.Mode = 0644
		}
		results = append(results, p)
		return nil
	}
	if strings.HasSuffix(a.Path, ".zip") {
		ra, ok := r.(io.ReaderAt)
		if !ok {
			return nil, errors.New("zip source unavailable")
		}
		zr, e := zip.NewReader(ra, a.Size)
		if e != nil {
			return nil, e
		}
		if len(zr.File) > 1024 {
			return nil, errors.New("core ZIP entry bound exceeded")
		}
		for _, m := range zr.File {
			name := strings.TrimSuffix(m.Name, "/")
			if !safeMember(name) {
				return nil, errors.New("unsafe core ZIP entry")
			}
			if m.FileInfo().IsDir() {
				continue
			}
			if !m.Mode().IsRegular() {
				return nil, errors.New("nonregular core ZIP entry")
			}
			if m.UncompressedSize64 > maxFreshMember {
				return nil, errors.New("oversized core ZIP member")
			}
			f, e := m.Open()
			if e != nil {
				return nil, e
			}
			e = add(name, f, int64(m.UncompressedSize64))
			if e == nil {
				_, e = io.Copy(io.Discard, &contextLegacyReader{ctx: ctx, r: f})
			}
			f.Close()
			if e != nil {
				return nil, e
			}
		}
	} else if strings.HasSuffix(a.Path, ".tar.gz") {
		gz, e := gzip.NewReader(r)
		if e != nil {
			return nil, e
		}
		defer gz.Close()
		tr := tar.NewReader(io.LimitReader(gz, 256<<20))
		count := 0
		for {
			m, e := tr.Next()
			if errors.Is(e, io.EOF) {
				break
			}
			if e != nil {
				return nil, e
			}
			count++
			name := strings.TrimSuffix(strings.TrimPrefix(m.Name, "./"), "/")
			if count > 1024 || !safeMember(name) || m.Size < 0 || m.Size > maxFreshMember {
				return nil, errors.New("unsafe core tar entry")
			}
			if m.Typeflag == tar.TypeDir {
				continue
			}
			if m.Typeflag != tar.TypeReg && m.Typeflag != tar.TypeRegA {
				return nil, errors.New("nonregular core tar entry")
			}
			if e = add(name, tr, m.Size); e != nil {
				return nil, e
			}
		}
	} else {
		return nil, errors.New("unsupported core archive")
	}
	if len(results) != len(want) {
		return nil, errors.New("required archive core member missing")
	}
	return results, nil
}
func stageFreshAssets(ctx context.Context, stage string, p BootstrapPlan, m update.Manifest, source update.DirectoryFetcher) ([]freshPayload, error) {
	by := map[string]update.Artifact{}
	for _, a := range m.Files {
		by[a.Path] = a
	}
	paths := []freshPayload{}
	for _, pin := range p.CoreAssets {
		if pin.TargetPath == "" || (strings.HasPrefix(pin.BundlePath, "bin/") && pin.BundlePath != WebRelayArtifactPath) {
			continue
		}
		a, ok := by[pin.BundlePath]
		if !ok {
			return nil, errors.New("required offline core asset missing")
		}
		if pin.ArchiveMember != "" {
			v, e := stageArchiveMembers(ctx, source, a, pin, stage)
			if e != nil {
				return nil, e
			}
			for _, q := range v {
				if q.Target == CaddyCorePath && q.Digest != CaddyCoreSHA256 {
					return nil, errors.New("pinned Caddy executable digest mismatch")
				}
				if q.Target == "/opt/onyx-panel/xray/xray" && q.Digest != XrayVerifiedBaselineBinarySHA256 {
					return nil, errors.New("pinned Xray executable digest mismatch")
				}
			}
			paths = append(paths, v...)
			continue
		}
		r, e := source.Open(ctx, a)
		if e != nil {
			return nil, e
		}
		q, e := extractMember(ctx, r, filepath.Join(stage, "core-"+filepath.Base(pin.TargetPath)), a.Size)
		r.Close()
		if e != nil || q.Digest != a.SHA256 {
			return nil, errors.New("direct core asset digest mismatch")
		}
		q.Target = pin.TargetPath
		q.Owner = pin.Owner
		q.Group = pin.Group
		q.Mode = pin.InstallMode
		paths = append(paths, q)
	}
	return paths, nil
}
