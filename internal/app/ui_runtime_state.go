package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// OpenFlux reads controller config, never calls a provider. Active evidence is
// the actual per-unit state in the already batched metric collector.
func (a *App) uiFluxProfiles(ctx context.Context, now time.Time) ([]store.Document, error) {
	var s OpenFluxState
	var e error
	if a.cfg.OpenFlux != nil {
		s, e = a.cfg.OpenFlux.ReadOpenFlux(ctx)
	} else if a.cfg.Root != "" {
		s.Main, e = openflux.Load(a.cfg.Root, "main")
		if e == nil {
			s.Profiles, e = openflux.ExtraConfigs(a.cfg.Root)
		}
	} else {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	d, me := store.ReadOrEmpty(a.state.Metrics)
	latest := store.Object(d["latest"])
	stamp := store.Integer(latest["time"])
	fault, fe := store.ReadOrEmpty(a.state.MetricsError)
	fresh := me == nil && fe == nil && stamp > 0 && stamp <= now.Unix() && now.Unix()-stamp <= 120 && store.Integer(fault["time"]) < stamp
	evidence := store.Object(store.Object(latest["services"])["openflux_profiles"])
	out := []store.Document{}
	seen := map[string]bool{}
	for _, p := range fluxProfiles(s) {
		if len(out) >= openflux.MaxProfiles+1 {
			break
		}
		if !openflux.Configured(p) {
			continue
		}
		id := store.String(p["id"])
		if id == "" {
			id = "main"
		}
		if !openflux.ProfileID(id) || seen[id] {
			continue
		}
		seen[id] = true
		u, e := openflux.ValidateURL(store.String(p["url"]), openflux.Transport(p))
		if e != nil {
			continue
		}
		state := store.String(store.Object(evidence[id])["state"])
		// Equal timestamp is ambiguous if mutation and sample happened in the same second.
		updated := store.Integer(p["updated_at"])
		known := fresh && stamp > updated && (state == "active" || state == "inactive" || state == "failed")
		active := known && state == "active" && openflux.Enabled(p)
		row := openflux.State(p, nil, active, false)
		row["id"] = id
		row["url"] = u
		row["activity_known"] = known
		if !openflux.Enabled(p) {
			row["activity_known"] = true
		}
		out = append(out, row)
	}
	return out, nil
}
func (a *App) fluxStateCacheSafe() bool {
	if a.cfg.OpenFlux != nil {
		return false
	} // an arbitrary in-process controller has no file revision contract
	if a.cfg.Root == "" {
		return true
	}
	p, _ := openflux.ProfilePaths(a.cfg.Root, "main")
	if _, e := os.Lstat(p.State); !os.IsNotExist(e) {
		return false
	}
	profiles := filepath.Join(p.Dir, "profiles")
	i, e := os.Lstat(profiles)
	if os.IsNotExist(e) {
		return true
	}
	if e != nil || !i.IsDir() {
		return false
	}
	entries, e := os.ReadDir(profiles)
	return e == nil && len(entries) == 0 // no configured profile: previous fast path
}
func regularMarker(path string) bool { f, e := os.Lstat(path); return e == nil && f.Mode().IsRegular() }
func (a *App) settingsRuntimeExtras(panel, extra store.Document) (bool, bool) {
	// Read only persisted local configuration, no provider connection checks.
	cloudPath := filepath.Join(a.state.StateDir, "cloud-backup.json")
	if a.cfg.Cloud != nil {
		cloudPath = a.cfg.Cloud.Path
	}
	accounts, e := store.ReadOrEmpty(cloudPath)
	status := store.Document{}
	if e == nil {
		for _, k := range []string{"yandex", "mailru", "gdrive"} {
			d := store.Object(accounts[k])
			configured := false
			switch k {
			case "yandex":
				configured = store.String(d["token"]) != ""
			case "mailru":
				configured = store.String(d["email"]) != "" && (store.String(d["password"]) != "" || store.String(d["refresh_token"]) != "")
			case "gdrive":
				configured = store.String(d["client_id"]) != "" && store.String(d["refresh_token"]) != ""
			}
			status[k] = store.Document{"connected": configured, "configured_only": configured}
			if configured {
				status[k] = store.Document{"connected": true, "configured_only": true, "detail": "Настроено · связь не проверена"}
			}
		}
	}
	if e != nil {
		for _, k := range []string{"yandex", "mailru", "gdrive"} {
			status[k] = store.Document{"connected": false, "detail": "Состояние аккаунта недоступно"}
		}
	}
	extra["cloud"] = status
	// Only non-secret backup selection and result fields enter the renderer.
	cfg := store.Document{}
	for k, v := range store.Object(store.Object(panel["backups"])["cloud"]) {
		if k != "yandex" && k != "mailru" && k != "gdrive" {
			continue
		}
		p := store.Object(v)
		last := store.Object(p["last"])
		// Legacy stores result at provider root; preserve either shape.
		if last == nil {
			last = p
		}
		label := "результат сохранён"
		if ok, exists := last["ok"].(bool); exists {
			if ok {
				label = "загружено"
			} else {
				label = "ошибка загрузки"
			}
		}
		cfg[k] = store.Document{"enabled": store.Boolean(p["enabled"]), "last": store.Document{"ts": store.Integer(last["ts"]), "message": label}}
	}
	extra["cloud_cfg"] = cfg
	unbound := regularMarker(filepath.Join(a.state.ConfigDir, "unbound.enabled"))
	adblock := regularMarker(filepath.Join(a.state.ConfigDir, "adblock.enabled"))
	for name, key := range map[string]string{"ufw-owned.json": "fw_owned", "ufw-extra.json": "fw_extra"} {
		if d, e := store.ReadObject(filepath.Join(a.state.ConfigDir, name)); e == nil {
			if rules := store.Array(d["rules"]); rules != nil {
				extra[key] = rules
			}
		}
	}
	ufw := smallText(filepath.Join(filepath.Dir(a.state.ConfigDir), "ufw", "ufw.conf"))
	extra["fw_known"] = strings.Contains(strings.ToUpper(ufw), "ENABLED")
	extra["fw_enabled"] = securitypolicy.UFWEnabled(true, ufw)
	metrics, me := store.ReadOrEmpty(a.state.Metrics)
	latest := store.Object(metrics["latest"])
	fault, fe := store.ReadOrEmpty(a.state.MetricsError)
	stamp := store.Integer(latest["time"])
	now := a.now().Unix()
	if me == nil && fe == nil && stamp > 0 && stamp <= now && now-stamp <= 120 && store.Integer(fault["time"]) < stamp {
		// Sampler's bounded local kernel snapshot, not an on-request probe.
		extra["fw_sockets"] = store.Array(latest["listener_inventory"])
	}
	return unbound, adblock
}
