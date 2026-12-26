package backup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

var crossSkip = map[string]bool{"panel/api.key": true, "onyx-panel/mtproto-host": true, "panel/location.json": true, "onyx-panel/manifest": true, "panel/reality.json": true, "onyx-panel/xray-path": true, "onyx-xray/config.json": true}
var crossFields = []string{"subscriptions", "users", "expires", "site", "max_devices", "limit_disabled", "failover", "pending", "op_error", "device_secrets", "plans", "trial"}

type RestorePlan struct {
	CrossDomain bool
	Files       map[string][]byte
}

func Plan(a *Archive, domain string, target store.Document) (RestorePlan, error) {
	src := store.String(a.Manifest["domain"])
	plan := RestorePlan{CrossDomain: src != "" && src != domain, Files: map[string][]byte{}}
	for n, b := range a.Files {
		if _, e := destination("/", n); e != nil {
			return plan, e
		}
		if plan.CrossDomain && crossSkip[n] {
			continue
		}
		plan.Files[n] = append([]byte(nil), b...)
	}
	if plan.CrossDomain {
		current := store.Document{}
		for k, v := range target {
			current[k] = v
		}
		incoming, e := decode(plan.Files["panel/data.json"])
		if e != nil {
			return plan, e
		}
		for _, k := range crossFields {
			if v, ok := incoming[k]; ok {
				current[k] = v
			}
		}
		plan.Files["panel/data.json"], e = json.Marshal(current)
		if e != nil {
			return plan, e
		}
	}
	return plan, nil
}

func atomicBytes(path string, b []byte, mode os.FileMode) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".onyx-backup-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = f.Chmod(mode); e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

// Apply is the legacy file-only API. The validator does not qualify service
// reconciliation; deployment must use ApplyDurable with real runtime hooks.
func Apply(root, domain, version string, a *Archive, now time.Time, validate func(RestorePlan) error) (string, error) {
	return applyTransaction(root, domain, version, a, now, false, RestoreHooks{Reconcile: validate})
}

var backupName = regexpMust()

func regexpMust() func(string) bool {
	return func(n string) bool {
		if !strings.HasPrefix(n, "onyx-backup-") || !strings.HasSuffix(n, ".tar.gz") {
			return false
		}
		_, e := time.Parse("20060102-150405", strings.TrimSuffix(strings.TrimPrefix(n, "onyx-backup-"), ".tar.gz"))
		return e == nil
	}
}
func Due(state store.Document, now time.Time) bool {
	b := store.Object(state["backups"])
	hour := 4
	if v, ok := b["hour"]; ok {
		hour = int(store.Integer(v))
	}
	return store.String(b["mode"]) == "telegram" && now.Hour() == hour && store.String(store.Object(b["last"])["day"]) != now.Format("2006-01-02")
}
func Targets(state store.Document) []string {
	cloud := store.Object(store.Object(state["backups"])["cloud"])
	var out []string
	for _, k := range []string{"yandex", "mailru", "gdrive"} {
		if store.Boolean(store.Object(cloud[k])["enabled"]) {
			out = append(out, k)
		}
	}
	return out
}
func Keep(state store.Document) int {
	n := int(store.Integer(store.Object(state["backups"])["keep"]))
	if n == 0 {
		n = 7
	}
	if n < 3 {
		n = 3
	}
	return n
}
func SaveLocal(dir string, blob []byte, now time.Time, keep int) (string, error) {
	if _, e := Parse(blob); e != nil {
		return "", e
	}
	name := "onyx-backup-" + now.Format("20060102-150405") + ".tar.gz"
	p := filepath.Join(dir, name)
	if e := atomicBytes(p, blob, 0600); e != nil {
		return "", e
	}
	es, e := os.ReadDir(dir)
	if e != nil {
		return p, e
	}
	names := []string{}
	for _, ent := range es {
		if backupName(ent.Name()) && ent.Type().IsRegular() {
			names = append(names, ent.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if keep < 3 {
		keep = 3
	}
	for i := keep; i < len(names); i++ {
		if e = os.Remove(filepath.Join(dir, names[i])); e != nil {
			return p, e
		}
	}
	return p, nil
}
func RecordResult(state store.Document, now time.Time, size int, ok bool, message string, cloud map[string]bool) {
	b := store.Object(state["backups"])
	if b == nil {
		b = store.Document{}
		state["backups"] = b
	}
	b["last"] = store.Document{"day": now.Format("2006-01-02"), "ts": now.Unix(), "ok": ok, "message": message, "size": size}
	c := store.Object(b["cloud"])
	if c == nil {
		c = store.Document{}
		b["cloud"] = c
	}
	for t, ok := range cloud {
		if t != "yandex" && t != "mailru" && t != "gdrive" {
			continue
		}
		entry := store.Object(c[t])
		if entry == nil {
			entry = store.Document{}
			c[t] = entry
		}
		entry["ts"] = now.Unix()
		entry["ok"] = ok
		if ok {
			entry["message"] = "загружено"
		} else {
			entry["message"] = "ошибка загрузки"
		}
	}
}
