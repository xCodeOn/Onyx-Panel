// Package backup handles bounded, legacy-compatible backup files.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const MaxArchive = 12 << 20
const MaxFile = 4 << 20
const MaxEntries = 200

var awgName = regexp.MustCompile("^onyx-panel/awg/[a-f0-9]{16}\\.json$")

type spec struct {
	path     string
	required bool
}

var files = map[string]spec{
	"panel/data.json":            {"var/lib/onyx-panel/data.json", true},
	"panel/site-draft.html":      {"var/lib/onyx-panel/site-draft.html", false},
	"panel/site-source.html":     {"var/lib/onyx-panel/site-source.html", false},
	"panel/custom-presets.json":  {"var/lib/onyx-panel/custom-presets.json", false},
	"panel/cascades.json":        {"var/lib/onyx-panel/cascades.json", false},
	"panel/routing.json":         {"var/lib/onyx-panel/routing.json", false},
	"panel/warp.json":            {"var/lib/onyx-panel/warp.json", false},
	"panel/reality.json":         {"var/lib/onyx-panel/reality.json", false},
	"panel/location.json":        {"var/lib/onyx-panel/location.json", false},
	"panel/api.key":              {"var/lib/onyx-panel/api.key", false},
	"onyx-panel/users.json":      {"etc/onyx-panel/users.json", true},
	"onyx-panel/mtproxy-secrets": {"etc/onyx-panel/mtproxy-secrets", false},
	"onyx-panel/mtproto-host":    {"etc/onyx-panel/mtproto-host", false},
	"onyx-panel/manifest":        {"etc/onyx-panel/manifest", false},
	"onyx-panel/xray-path":       {"etc/onyx-panel/xray-path", false},
	"onyx-xray/config.json":      {"etc/onyx-panel-xray/config.json", false},
}

type Archive struct {
	Manifest store.Document
	Files    map[string][]byte
}

func destination(root, name string) (string, error) {
	if f, ok := files[name]; ok {
		return filepath.Join(root, f.path), nil
	}
	if awgName.MatchString(name) {
		return filepath.Join(root, "etc/onyx-panel/awg", filepath.Base(name)), nil
	}
	return "", errors.New("unknown archive entry")
}
func decode(raw []byte) (store.Document, error) {
	var d store.Document
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&d); err != nil || d == nil {
		return nil, errors.New("invalid JSON object")
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing JSON")
	}
	return d, nil
}
func Parse(blob []byte) (*Archive, error) {
	if len(blob) > MaxArchive {
		return nil, errors.New("archive too large")
	}
	gz, e := gzip.NewReader(bytes.NewReader(blob))
	if e != nil {
		return nil, errors.New("invalid gzip")
	}
	defer gz.Close()
	// Bound *all* decompressed bytes including hidden tar metadata/padding.
	raw, e := io.ReadAll(io.LimitReader(gz, MaxArchive+(2<<20)+1))
	if e != nil || len(raw) > MaxArchive+(2<<20) {
		return nil, errors.New("invalid or oversized gzip")
	}
	tr := tar.NewReader(bytes.NewReader(raw))
	a := &Archive{Files: map[string][]byte{}}
	total := int64(0)
	count := 0
	seen := map[string]bool{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, errors.New("invalid tar")
		}
		count++
		name := strings.TrimPrefix(h.Name, "./")
		if count > MaxEntries || h.Size < 0 || h.Size > MaxFile || h.Typeflag != tar.TypeReg || seen[name] {
			return nil, errors.New("invalid archive entry")
		}
		seen[name] = true
		total += h.Size
		if total > MaxArchive {
			return nil, errors.New("archive too large")
		}
		if name != "manifest.json" {
			if _, e := destination("/", name); e != nil {
				return nil, e
			}
		}
		b, e := io.ReadAll(tr)
		if e != nil || int64(len(b)) != h.Size {
			return nil, errors.New("truncated archive")
		}
		if name == "manifest.json" {
			a.Manifest, e = decode(b)
			if e != nil {
				return nil, e
			}
		} else {
			if strings.HasSuffix(name, ".json") {
				if !json.Valid(b) {
					return nil, fmt.Errorf("invalid JSON: %s", name)
				}
			}
			a.Files[name] = b
		}
	}
	if store.String(a.Manifest["app"]) != "onyx-panel" || a.Files["panel/data.json"] == nil {
		return nil, errors.New("not an Onyx full backup")
	}
	if _, e := decode(a.Files["panel/data.json"]); e != nil {
		return nil, errors.New("invalid panel data")
	}
	if b := a.Files["onyx-panel/users.json"]; b != nil {
		d, _ := decode(b)
		if _, ok := d["users"].([]any); !ok {
			return nil, errors.New("invalid users")
		}
		if _, ok := d["subscriptions"].([]any); !ok {
			return nil, errors.New("invalid subscriptions")
		}
	}
	return a, nil
}
func safePath(root, p string) error {
	rel, e := filepath.Rel(root, p)
	if e != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return errors.New("outside root")
	}
	current := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		fi, e := os.Lstat(current)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return e
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink not allowed")
		}
	}
	return nil
}
func read(root, p string) ([]byte, error) {
	if e := safePath(root, p); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > MaxFile {
		return nil, errors.New("invalid backup source")
	}
	return io.ReadAll(io.LimitReader(f, MaxFile+1))
}
func Build(root, domain, version string, now time.Time) ([]byte, error) {
	a := Archive{Manifest: store.Document{"app": "onyx-panel", "domain": domain, "version": version, "exported": now.Unix()}, Files: map[string][]byte{}}
	for n, s := range files {
		p, _ := destination(root, n)
		b, e := read(root, p)
		if os.IsNotExist(e) && !s.required {
			continue
		}
		if e != nil {
			return nil, fmt.Errorf("cannot back up %s: %w", n, e)
		}
		a.Files[n] = b
	}
	dir := filepath.Join(root, "etc/onyx-panel/awg")
	if e := safePath(root, dir); e != nil {
		return nil, e
	}
	entries, e := os.ReadDir(dir)
	if e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	for _, entry := range entries {
		n := "onyx-panel/awg/" + entry.Name()
		if !awgName.MatchString(n) {
			continue
		}
		p, _ := destination(root, n)
		b, e := read(root, p)
		if e != nil {
			return nil, e
		}
		a.Files[n] = b
	}
	return Encode(&a, now)
}
func Encode(a *Archive, now time.Time) ([]byte, error) {
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	tw := tar.NewWriter(gz)
	data, e := json.Marshal(a.Manifest)
	if e != nil {
		return nil, e
	}
	total := len(data)
	names := []string{}
	for n := range a.Files {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names)+1 > MaxEntries {
		return nil, errors.New("too many files")
	}
	write := func(name string, b []byte) error {
		if len(b) > MaxFile {
			return errors.New("file too large")
		}
		if e := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(b)), ModTime: now}); e != nil {
			return e
		}
		_, e := tw.Write(b)
		return e
	}
	if e = write("manifest.json", data); e != nil {
		return nil, e
	}
	for _, n := range names {
		if _, e = destination("/", n); e != nil {
			return nil, e
		}
		b := a.Files[n]
		total += len(b)
		if total > MaxArchive {
			return nil, errors.New("archive too large")
		}
		if e = write(n, b); e != nil {
			return nil, e
		}
	}
	if e = tw.Close(); e != nil {
		return nil, e
	}
	if e = gz.Close(); e != nil {
		return nil, e
	}
	if _, e = Parse(out.Bytes()); e != nil {
		return nil, e
	}
	return out.Bytes(), nil
}
func Preview(a *Archive, domain string, currentData, currentUsers store.Document) store.Document {
	data, _ := decode(a.Files["panel/data.json"])
	users, _ := decode(a.Files["onyx-panel/users.json"])
	prof := func(d store.Document) (int, map[string]bool) {
		n := 0
		names := map[string]bool{}
		for _, u := range store.Array(d["users"]) {
			x := store.Object(u)
			if x != nil && store.String(x["id"]) != "primary" {
				n++
				names[store.String(x["name"])] = true
			}
		}
		return n, names
	}
	n, names := prof(users)
	cn, old := prof(currentUsers)
	fresh := []string{}
	for name := range names {
		if !old[name] {
			fresh = append(fresh, name)
		}
	}
	sort.Strings(fresh)
	total := len(fresh)
	if total > 8 {
		fresh = fresh[:8]
	}
	subs := 0
	devices := 0
	for _, s := range store.Array(data["subscriptions"]) {
		x := store.Object(s)
		if x == nil {
			continue
		}
		subs++
		for _, dev := range store.Array(x["devices"]) {
			if d := store.Object(dev); d != nil && !store.Boolean(d["revoked"]) {
				devices++
			}
		}
	}
	awg := 0
	for name := range a.Files {
		if awgName.MatchString(name) {
			awg++
		}
	}
	src := store.String(a.Manifest["domain"])
	return store.Document{"version": a.Manifest["version"], "exported": a.Manifest["exported"], "domain": src, "current_domain": domain, "cross_domain": src != "" && src != domain, "counts": store.Document{"profiles": n, "subscriptions": subs, "devices": devices, "expires": len(store.Object(data["expires"])), "awg": awg}, "current": store.Document{"profiles": cn, "subscriptions": len(store.Array(currentData["subscriptions"]))}, "draft": a.Files["panel/site-draft.html"] != nil, "published_site": a.Files["panel/site-source.html"] != nil, "new_clients": fresh, "total_new": total}
}
