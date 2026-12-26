package ui

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
)

type immutableAsset struct {
	raw, gzip         []byte
	etagRaw, etagGzip string
}

var staticAssets sync.Map

func loadAsset(name string) (immutableAsset, error) {
	if dashboardFontFile(name) {
		return immutableAsset{}, fmt.Errorf("external dashboard font must use verified renderer provider")
	}
	if cached, ok := staticAssets.Load(name); ok {
		return cached.(immutableAsset), nil
	}
	raw, err := files.ReadFile("assets/" + name)
	if err != nil {
		return immutableAsset{}, err
	}
	a := makeAsset(raw, name == "app.js")
	actual, _ := staticAssets.LoadOrStore(name, a)
	return actual.(immutableAsset), nil
}

// A per-renderer stylesheet has path-dependent bytes, so it must not share
// an ETag or gzip representation with a different administration prefix.
func makeAsset(raw []byte, compress bool) immutableAsset {
	a := immutableAsset{raw: raw, etagRaw: fmt.Sprintf("\"%x\"", sha256.Sum256(raw))}
	if compress {
		var b bytes.Buffer
		g, _ := gzip.NewWriterLevel(&b, gzip.DefaultCompression)
		g.Write(raw)
		g.Close()
		if b.Len() < len(raw) {
			a.gzip = b.Bytes()
			a.etagGzip = fmt.Sprintf("\"%x\"", sha256.Sum256(a.gzip))
		}
	}
	return a
}

func stylesheetAsset(prefix string) (immutableAsset, error) {
	raw, err := files.ReadFile("assets/app.css")
	if err != nil {
		return immutableAsset{}, err
	}
	// The original installed CSS resolves font URLs through ONYX_PANEL_PATH.
	// Rewrite only these root-relative font URLs; preserve all other CSS bytes.
	raw = bytes.ReplaceAll(raw, []byte(`url("/__font/`), []byte(`url("`+prefix+`/__font/`))
	return makeAsset(raw, true), nil
}
func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		v, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.TrimSpace(v) != "gzip" {
			continue
		}
		for _, param := range strings.Split(params, ";") {
			k, val, ok := strings.Cut(strings.TrimSpace(param), "=")
			if ok && strings.TrimSpace(k) == "q" {
				q, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
				if err != nil || q <= 0 {
					return false
				}
			}
		}
		return true
	}
	return false
}
func (r *Renderer) ServeAsset(w http.ResponseWriter, req *http.Request) bool {
	p := req.URL.Path
	if p == "/favicon.ico" {
		p = r.path + "/__logo"
	}
	if !strings.HasPrefix(p, r.path+"/__") {
		return false
	}
	route := strings.TrimPrefix(p, r.path+"/")
	var file, mime string
	var data []byte
	var err error
	cache := "public, max-age=86400"
	switch route {
	case "__favicon":
		file, mime = "onyx-favicon.png", "image/png"
	case "__logo":
		file, mime = "onyx-logo.png", "image/png"
	case "__granny":
		file, mime = "granny.gif", "image/gif"
	case "__static/app.css":
		file, mime = "app.css", "text/css; charset=utf-8"
	case "__static/app.js":
		file, mime = "app.js", "text/javascript; charset=utf-8"
	case "__/manifest.webmanifest":
		icons := make([]map[string]string, 0, 4)
		for _, n := range []string{"192", "512", "1024", "maskable"} {
			size, purpose := n+"x"+n, "any"
			if n == "maskable" {
				size, purpose = "512x512", "maskable"
			}
			icons = append(icons, map[string]string{"src": r.path + "/__icon/" + n, "sizes": size, "type": "image/png", "purpose": purpose})
		}
		data, err = json.Marshal(map[string]any{"name": "Onyx Panel", "short_name": "Onyx Panel", "start_url": r.path + "/dashboard", "display": "standalone", "background_color": "#071116", "theme_color": "#0f2028", "id": r.path + "/", "lang": NegotiateLanguage(req.Header.Get("Accept-Language")), "icons": icons})
		mime, cache = "application/manifest+json", "no-store"
	case "__/sw.js":
		data = []byte("const VER=" + fmt.Sprintf("%q", r.version) + `;const SCOPE=self.registration.scope;const ICON=SCOPE+'__favicon';self.addEventListener('install',e=>self.skipWaiting());self.addEventListener('activate',e=>{e.waitUntil(self.clients.claim())});self.addEventListener('fetch',()=>{});self.addEventListener('push',e=>{e.waitUntil((async()=>{const show=(title,txt,tag)=>self.registration.showNotification(title,{body:txt,tag,icon:ICON,badge:ICON,data:{url:SCOPE}});try{const r=await fetch(SCOPE+'notifications',{cache:'no-store'});if(!r.ok||r.redirected)throw new Error('no session');const d=await r.json();const fresh=(Array.isArray(d.items)?d.items:[]).filter(i=>!i.read).slice(-3).reverse();if(!fresh.length)throw new Error('empty');await Promise.all(fresh.map(i=>{const v=String(i.version||'').replace(/^v/,'');const t=i.kind==='available'?'Доступна версия '+v:i.kind==='changelog'?'Onyx Panel '+v+' обновлена':i.kind==='alert'?'Сервер':i.kind==='limit'?'Лимит трафика':i.kind==='openflux'?'OpenFlux':'Onyx Panel';return show(t,(i.changes&&i.changes[0])||'Новое событие в панели',(i.kind||'')+':'+v+':'+(i.created||''))}));}catch(err){await show('Onyx Panel','Новое событие в панели','onyx:'+Date.now())}})())});self.addEventListener('notificationclick',e=>{e.waitUntil((async()=>{const url=(e.notification.data&&e.notification.data.url)||SCOPE;e.notification.close();const list=await self.clients.matchAll({type:'window',includeUncontrolled:true});for(const c of list){if(c.url.indexOf(url)===0){await c.focus();return}}await self.clients.openWindow(url)})())});`)
		mime, cache = "text/javascript; charset=utf-8", "no-store"
		w.Header().Set("Service-Worker-Allowed", r.path+"/")
	default:
		if strings.HasPrefix(route, "__icon/") {
			name := strings.TrimPrefix(route, "__icon/")
			switch name {
			case "192", "512", "maskable":
				file = "onyx-logo-" + name + ".png"
			case "1024":
				file = "onyx-logo.png"
			}
			mime = "image/png"
		}
		if strings.HasPrefix(route, "__font/") {
			name := strings.TrimPrefix(route, "__font/")
			if name == path.Base(name) && strings.HasSuffix(name, ".woff2") {
				file, mime = "fonts/"+name, "font/woff2"
			}
		}
		if strings.HasPrefix(route, "__flag/") {
			name := strings.TrimPrefix(route, "__flag/")
			if name == path.Base(name) && len(name) == 6 && name[0] >= 'a' && name[0] <= 'z' && name[1] >= 'a' && name[1] <= 'z' && strings.HasSuffix(name, ".svg") {
				file, mime = "flags/"+name, "image/svg+xml"
			}
		}
	}
	etag := ""
	if file != "" {
		a := r.css
		var e error
		if dashboardFontFile(file) {
			a, e = r.fonts.get(file)
		} else if file != "app.css" {
			a, e = loadAsset(file)
		}
		if e != nil && strings.HasPrefix(file, "flags/") {
			a, e = loadAsset("flags/un.svg")
		}
		err = e
		data = a.raw
		etag = a.etagRaw
		if file == "app.css" || file == "app.js" {
			cache = "private, max-age=86400"
			w.Header().Set("Vary", "Accept-Encoding")
			w.Header().Set("Referrer-Policy", "no-referrer")
			if acceptsGzip(req.Header.Get("Accept-Encoding")) && len(a.gzip) > 0 {
				data = a.gzip
				etag = a.etagGzip
				w.Header().Set("Content-Encoding", "gzip")
			}
		}
		if strings.HasPrefix(file, "fonts/") {
			cache = "public, max-age=31536000, immutable"
		}
		if strings.HasPrefix(file, "flags/") {
			cache = "public, max-age=604800, immutable"
		}
	}
	if err != nil || len(data) == 0 {
		http.NotFound(w, req)
		return true
	}
	if req.Method != "GET" && req.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return true
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Cache-Control", cache)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if cache != "no-store" {
		if etag == "" {
			etag = fmt.Sprintf("\"%x\"", sha256.Sum256(data))
		}
		w.Header().Set("ETag", etag)
		if req.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return true
		}
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	if req.Method != "HEAD" {
		w.Write(data)
	}
	return true
}
