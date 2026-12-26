// Package openflux holds legacy-compatible configuration and state planning.
// It does not execute networking, provider authorization, or service changes.
package openflux

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const ConfigDir = "/etc/onyx-panel/openflux"
const Version = "1.0.0"
const Codec = "batched"
const Mode = "l4"
const MaxProfiles = 32
const DeadAfter = 2
const SwapCooldown = 3600

var idPattern = regexp.MustCompile("^[a-f0-9]{16}$")
var mailPath = regexp.MustCompile("^/public/[^/]+/[^/]+/?$")

func CleanTransport(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		v = "yandex"
	}
	if v != "yandex" && v != "mailru" {
		return "", errors.New("invalid OpenFlux transport")
	}
	return v, nil
}
func Transport(d store.Document) string {
	v, e := CleanTransport(store.String(d["transport"]))
	if e != nil {
		return "yandex"
	}
	return v
}
func ValidateURL(value, transport string) (string, error) {
	t, e := CleanTransport(transport)
	if e != nil {
		return "", e
	}
	v := strings.TrimSpace(value)
	if len(v) == 0 || len(v) > 2048 {
		return "", errors.New("invalid document URL")
	}
	for _, r := range v {
		if r < 32 || r == 127 {
			return "", errors.New("invalid document URL")
		}
	}
	u, e := url.Parse(v)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Path == "" || u.Path == "/" || (u.Port() != "" && u.Port() != "443") {
		return "", errors.New("invalid public HTTPS document URL")
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	allowed := h == "yandex.ru" || h == "yandex.com" || strings.HasSuffix(h, ".yandex.ru") || strings.HasSuffix(h, ".yandex.com")
	if t == "mailru" {
		allowed = h == "cloud.mail.ru" && mailPath.MatchString(u.Path)
	}
	if !allowed {
		return "", errors.New("invalid provider document URL")
	}
	return v, nil
}
func CleanName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || utf8.RuneCountInString(s) > 80 {
		return "", errors.New("invalid profile name")
	}
	for _, r := range s {
		if r < 32 || r == 127 {
			return "", errors.New("invalid profile name")
		}
	}
	return s, nil
}
func CleanPlatform(s string) (string, error) {
	s = strings.ToLower(s)
	if s != "ios" && s != "android" {
		return "", errors.New("invalid platform")
	}
	return s, nil
}
func CleanExpiry(s string, loc *time.Location) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if loc == nil {
		loc = time.Local
	}
	d, e := time.ParseInLocation("2006-01-02", s, loc)
	if e != nil {
		return 0, errors.New("invalid expiry date")
	}
	return d.AddDate(0, 0, 1).Add(-time.Second).Unix(), nil
}
func ProfileID(id string) bool { return id == "main" || idPattern.MatchString(id) }

type Paths struct{ Dir, State, URL, Key, Enabled, Unit, Service string }

func ProfilePaths(root, id string) (Paths, error) {
	if !ProfileID(id) {
		return Paths{}, errors.New("invalid profile ID")
	}
	dir := filepath.Join(root, "etc/onyx-panel/openflux")
	service := "onyx-panel-openflux.service"
	if id != "main" {
		dir = filepath.Join(dir, "profiles", id)
		service = "onyx-panel-openflux-" + id + ".service"
	}
	return Paths{dir, filepath.Join(dir, "config.json"), filepath.Join(dir, "document-url"), filepath.Join(dir, "encryption-key"), filepath.Join(dir, "enabled"), filepath.Join(root, "etc/systemd/system", service), service}, nil
}
func Load(root, id string) (store.Document, error) {
	p, e := ProfilePaths(root, id)
	if e != nil {
		return nil, e
	}
	return store.ReadOrEmpty(p.State)
}
func ExtraConfigs(root string) ([]store.Document, error) {
	p, _ := ProfilePaths(root, "main")
	entries, e := os.ReadDir(filepath.Join(p.Dir, "profiles"))
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	out := []store.Document{}
	for _, ent := range entries {
		if !ent.IsDir() || !idPattern.MatchString(ent.Name()) {
			continue
		}
		d, e := Load(root, ent.Name())
		if e == nil && store.String(d["id"]) == ent.Name() {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := store.Integer(out[i]["created_at"]), store.Integer(out[j]["created_at"])
		if a == b {
			return store.String(out[i]["id"]) < store.String(out[j]["id"])
		}
		return a < b
	})
	return out, nil
}
func Configured(d store.Document) bool {
	return store.String(d["url"]) != "" && store.String(d["key"]) != ""
}
func Enabled(d store.Document) bool { v, ok := d["enabled"]; return !ok || store.Boolean(v) }
func copyDoc(d store.Document) store.Document {
	n := store.Document{}
	for k, v := range d {
		n[k] = v
	}
	return n
}
func newKey() (string, error) {
	b := make([]byte, 32)
	_, e := rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b), e
}
func CreateID() (string, error) {
	b := make([]byte, 8)
	_, e := rand.Read(b)
	return hex.EncodeToString(b), e
}
func MainConfig(previous store.Document, value, transport string, ios bool, now time.Time) (store.Document, error) {
	u, e := ValidateURL(value, transport)
	if e != nil {
		return nil, e
	}
	t, _ := CleanTransport(transport)
	d := copyDoc(previous)
	key := store.String(d["key"])
	if len(key) < 24 {
		key, e = newKey()
		if e != nil {
			return nil, e
		}
	}
	d["enabled"] = true
	d["url"] = u
	d["key"] = key
	d["transport"] = t
	d["codec"] = Codec
	d["mode"] = Mode
	d["ios_compatible"] = ios
	d["version"] = Version
	d["updated_at"] = now.Unix()
	return d, nil
}
func UsedURL(profiles []store.Document, excludeID, v string) bool {
	for _, d := range profiles {
		id := store.String(d["id"])
		if id == "" {
			id = "main"
		}
		if id != excludeID && (v == store.String(d["url"]) || v == store.String(d["fallback_url"])) {
			return true
		}
	}
	return false
}
func CreateProfile(profiles []store.Document, id, name, value, platform, transport, expiry string, now time.Time) (store.Document, error) {
	extra := 0
	for _, p := range profiles {
		pid := store.String(p["id"])
		if pid != "" && pid != "main" {
			extra++
		}
		if pid == id && id != "" {
			return nil, errors.New("duplicate profile ID")
		}
	}
	if extra >= MaxProfiles {
		return nil, errors.New("too many profiles")
	}
	if id == "" {
		var e error
		id, e = CreateID()
		if e != nil {
			return nil, e
		}
	}
	if !idPattern.MatchString(id) {
		return nil, errors.New("invalid profile ID")
	}
	name, e := CleanName(name)
	if e != nil {
		return nil, e
	}
	u, e := ValidateURL(value, transport)
	if e != nil {
		return nil, e
	}
	t, _ := CleanTransport(transport)
	plat, e := CleanPlatform(platform)
	if e != nil {
		return nil, e
	}
	if UsedURL(profiles, id, u) {
		return nil, errors.New("document already in use")
	}
	exp, e := CleanExpiry(expiry, now.Location())
	if e != nil {
		return nil, e
	}
	key, e := newKey()
	if e != nil {
		return nil, e
	}
	d := store.Document{"id": id, "name": name, "url": u, "platform": plat, "key": key, "enabled": true, "transport": t, "codec": Codec, "mode": Mode, "version": Version, "created_at": now.Unix(), "updated_at": now.Unix()}
	if exp != 0 {
		d["expires_at"] = exp
	}
	return d, nil
}
func SetEnabled(d store.Document, on bool, now time.Time) (store.Document, error) {
	if !Configured(d) {
		return nil, errors.New("profile unconfigured")
	}
	n := copyDoc(d)
	n["enabled"] = on
	n["updated_at"] = now.Unix()
	return n, nil
}
func Rotate(d store.Document, now time.Time) (store.Document, error) {
	n, e := SetEnabled(d, true, now)
	if e != nil {
		return nil, e
	}
	key, e := newKey()
	if e != nil {
		return nil, e
	}
	n["key"] = key
	return n, nil
}
func SetFallback(d store.Document, profiles []store.Document, value, transport string, now time.Time) (store.Document, error) {
	if !Configured(d) {
		return nil, errors.New("profile unconfigured")
	}
	t, e := CleanTransport(transport)
	if e != nil {
		return nil, e
	}
	u, e := ValidateURL(value, t)
	if e != nil {
		return nil, e
	}
	if t == Transport(d) || u == store.String(d["url"]) {
		return nil, errors.New("fallback must use another provider and document")
	}
	id := store.String(d["id"])
	if id == "" {
		id = "main"
	}
	if UsedURL(profiles, id, u) {
		return nil, errors.New("document already in use")
	}
	n := copyDoc(d)
	n["fallback_url"] = u
	n["fallback_transport"] = t
	n["updated_at"] = now.Unix()
	return n, nil
}
func ClearFallback(d store.Document, now time.Time) store.Document {
	n := copyDoc(d)
	delete(n, "fallback_url")
	delete(n, "fallback_transport")
	n["updated_at"] = now.Unix()
	return n
}
func SwapFallback(d store.Document, now time.Time) (store.Document, error) {
	n, e := SetEnabled(d, true, now)
	if e != nil {
		return nil, e
	}
	u := store.String(n["fallback_url"])
	t := store.String(n["fallback_transport"])
	if _, e = ValidateURL(u, t); e != nil || (t != "mailru" && t != "yandex") || t == Transport(d) {
		return nil, errors.New("invalid fallback")
	}
	n["url"], n["fallback_url"] = u, n["url"]
	n["transport"], n["fallback_transport"] = t, Transport(d)
	n["swapped_at"] = now.Unix()
	n["swaps"] = store.Integer(n["swaps"]) + 1
	return n, nil
}

// State redacts credentials by default; pass reveal only on authenticated private
// profile-editing routes. Health is supplied from local monitor state.
func State(d, health store.Document, active, reveal bool) store.Document {
	configured := Configured(d)
	id := store.String(d["id"])
	if id == "" {
		id = "main"
	}
	platform := store.String(d["platform"])
	if platform == "" {
		platform = "android"
		if store.Boolean(d["ios_compatible"]) {
			platform = "ios"
		}
	}
	name := store.String(d["name"])
	if name == "" {
		name = "OpenFlux"
	}
	n := store.Document{"id": id, "name": name, "platform": platform, "configured": configured, "enabled": configured && Enabled(d), "active": configured && active, "transport": Transport(d), "codec": Codec, "mode": Mode, "ios_compatible": platform == "ios", "encrypted": platform != "ios", "version": Version, "expires_at": d["expires_at"], "created_at": store.Integer(d["created_at"]), "health": health}
	if reveal && configured {
		n["url"] = d["url"]
		n["key"] = d["key"]
		n["fallback_url"] = d["fallback_url"]
		n["fallback_transport"] = d["fallback_transport"]
	}
	return n
}

// Controller is the explicit privileged adapter boundary. This package never
// calls systemd, writes service files or starts the component itself.
type Controller interface {
	Apply(context.Context, string, store.Document) error
	Remove(context.Context, string) error
	Active(context.Context, string) (bool, error)
}
