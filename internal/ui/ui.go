package ui

import (
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

// Exact app asset allowlist: dashboard fonts are a separately provisioned
// verified component, never included by an assets-directory wildcard.
//
//go:embed assets/app.js assets/app.css assets/public.css assets/icons.json assets/translation.json assets/translation-rules.json
//go:embed assets/granny.gif assets/onyx-favicon.png assets/onyx-logo.png assets/onyx-logo-192.png assets/onyx-logo-512.png assets/onyx-logo-maskable.png
//go:embed assets/flags assets/fonts/manrope-cyrillic-wght-normal.woff2 assets/fonts/manrope-latin-wght-normal.woff2
//go:embed assets/fonts/jetbrains-mono-cyrillic-wght-normal.woff2 assets/fonts/jetbrains-mono-latin-wght-normal.woff2 templates
var files embed.FS

var htmlEsc = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;")

func Escape(s string) string { return htmlEsc.Replace(s) }

var validPath = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)
var validToken = regexp.MustCompile(`^[A-Za-z0-9_.+~-]*$`)
var marker = regexp.MustCompile(`/ZZONYX(?:PATH|INVITEPATH)zz|ZZONYX[A-Za-z0-9_]+?zz`)

type templatePiece struct {
	text   string
	marker bool
}

func compileTemplate(s string) []templatePiece {
	var pieces []templatePiece
	last := 0
	for _, m := range marker.FindAllStringIndex(s, -1) {
		if m[0] > last {
			pieces = append(pieces, templatePiece{text: s[last:m[0]]})
		}
		pieces = append(pieces, templatePiece{text: s[m[0]:m[1]], marker: true})
		last = m[1]
	}
	if last < len(s) {
		pieces = append(pieces, templatePiece{text: s[last:]})
	}
	return pieces
}

type Renderer struct {
	path, version string
	templates     map[string]string
	icons         map[string]string
	compiled      map[string][]templatePiece
	css           immutableAsset
	fonts         *DashboardFonts
}

// New is the production constructor and uses the fixed trusted component.
func New(path, version string) (*Renderer, error) { return NewForRoot(path, version, "/") }

// NewForRoot preloads the verified component before constructing the view. A
// fixture caller must explicitly supply its staged root; it never consults the
// actual host's installed fonts.
func NewForRoot(path, version, root string) (*Renderer, error) {
	if !validPath.MatchString(path) || strings.Contains(path, "/../") || strings.HasSuffix(path, "/..") || !validToken.MatchString(version) {
		return nil, fmt.Errorf("unsafe panel path or version")
	}
	fonts, e := LoadDashboardFonts(root)
	if e != nil {
		return nil, e
	}
	return NewWithDashboardFonts(path, version, fonts)
}

// NewWithDashboardFonts only accepts an already validated immutable pair.
func NewWithDashboardFonts(path, version string, fonts *DashboardFonts) (*Renderer, error) {
	if !validPath.MatchString(path) || strings.Contains(path, "/../") || strings.HasSuffix(path, "/..") || !validToken.MatchString(version) {
		return nil, fmt.Errorf("unsafe panel path or version")
	}
	if !fonts.valid() {
		return nil, fmt.Errorf("dashboard font component unavailable")
	}
	r := &Renderer{path: path, version: version, templates: map[string]string{}, compiled: map[string][]templatePiece{}, fonts: fonts}
	entries, _ := files.ReadDir("templates")
	for _, e := range entries {
		b, err := files.ReadFile("templates/" + e.Name())
		if err != nil {
			return nil, err
		}
		r.templates[e.Name()] = string(b)
		r.compiled[e.Name()] = compileTemplate(string(b))
	}
	b, err := files.ReadFile("assets/icons.json")
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &r.icons); err != nil {
		return nil, err
	}
	r.css, err = stylesheetAsset(path)
	if err != nil {
		return nil, err
	}
	return r, nil
}
func (r *Renderer) Icon(key string) string { return r.icons[key] }
func (r *Renderer) Path() string           { return r.path }
func (r *Renderer) Version() string        { return r.version }
func token(s string) string {
	if validToken.MatchString(s) {
		return s
	}
	return ""
}
func (r *Renderer) render(name string, args ...string) string {
	values := make(map[string]string, len(args)/2+2)
	values["/ZZONYXPATHzz"] = r.path
	values["ZZONYXVERSIONzz"] = r.version
	for i := 0; i+1 < len(args); i += 2 {
		values[args[i]] = args[i+1]
	}
	var buffer strings.Builder
	size := 0
	pieces := r.compiled[name]
	for _, p := range pieces {
		if p.marker {
			if v, ok := values[p.text]; ok {
				size += len(v)
				continue
			}
		}
		size += len(p.text)
	}
	buffer.Grow(size)
	for _, p := range pieces {
		if p.marker {
			if v, ok := values[p.text]; ok {
				buffer.WriteString(v)
				continue
			}
		}
		buffer.WriteString(p.text)
	}
	return buffer.String()
}
func (r *Renderer) Login(totp bool) string {
	name := "login.html"
	if totp {
		name = "login-totp.html"
	}
	return r.render(name)
}
func (r *Renderer) Layout(title, body, active, domain, csrf, role string) string {
	csrf = token(csrf)
	if role != "observer" {
		role = "admin"
	}
	var nav strings.Builder
	for _, item := range [][3]string{{"dashboard", "Дашборд", "grid"}, {"users", "Клиенты", "users"}, {"nodes", "Ноды", "nodes"}, {"cascade", "Каскад", "cascade"}, {"routing", "Маршрутизация", "route"}, {"updates", "Обновления", "globe"}, {"settings", "Настройки", "settings"}} {
		state, current := "", ""
		if item[0] == active {
			state = " active"
			current = ` aria-current="page"`
		}
		fmt.Fprintf(&nav, `<a class="nav-button%s" href="%s/%s" data-tip="%s" aria-label="%s"%s>%s</a>`, state, r.path, item[0], item[1], item[1], current, r.Icon(item[2]))
	}
	restart, bell := "", ""
	if csrf != "" {
		restart = r.render("restart.html", "ZZONYXCSRFzz", csrf)
		if role == "admin" {
			bell = r.render("bell.html", "ZZONYXCSRFzz", csrf)
		}
	}
	return r.render("layout.html", "ZZONYXTITLEzz", Escape(title), "ZZONYXBODYzz", body, "ZZONYXROLEzz", role, "ZZONYXCSRFzz", csrf, "ZZONYXNAVzz", nav.String(), "ZZONYXRESTARTzz", restart, "ZZONYXBELLzz", bell)
}
func (r *Renderer) Updates(csrf, current string) string {
	// The version appears in script constants and visible text.
	current = token(current)
	return r.render("updates.html", "ZZONYXVERSIONzz", current, "ZZONYXCSRFzz", token(csrf))
}
func (r *Renderer) Logs(csrf string) string {
	return r.render("logs.html", "ZZONYXCSRFzz", token(csrf))
}
func (r *Renderer) DashboardPage(body, csrf string) string {
	return r.render("dashboard-shell.html", "ZZONYXBODYzz", body, "ZZONYXCSRFzz", token(csrf))
}
func (r *Renderer) Diagnostics(csrf string, state map[string]any) string {
	if state == nil {
		state = map[string]any{}
	}
	data, err := json.Marshal(state)
	if err != nil {
		data = []byte("{}")
	}
	var checks []map[string]any
	switch raw := state["checks"].(type) {
	case []map[string]any:
		checks = raw
	case []any:
		for _, v := range raw {
			if m, ok := v.(map[string]any); ok {
				checks = append(checks, m)
			}
		}
	}
	var b strings.Builder
	for _, c := range checks {
		fmt.Fprintf(&b, `<div class="diag-row run" data-diag="%s"><span class="diag-mark">…</span><div><b>%s</b><small>Ожидание проверки</small></div></div>`, Escape(stringValue(c["key"])), Escape(stringValue(c["label"])))
	}
	if b.Len() == 0 {
		b.WriteString(`<p class="empty">Нажмите «Запустить проверку» — панель прогонит чеклист и покажет результат по пунктам.</p>`)
	}
	return r.render("diagnostics.html", "ZZONYXCSRFzz", token(csrf), "ZZONYXDIAGSTATEzz", asciiJSON(data), "ZZONYXDIAGCHECKSzz", b.String())
}

// Preserve baseline JSON escaping and spacing while retaining Go's safe HTML
// escaping (notably closing script tags). JSON maps use deterministic Go order.
func asciiJSON(data []byte) string {
	var b strings.Builder
	inString, escaped := false, false
	for _, c := range string(data) {
		if inString {
			if escaped {
				b.WriteRune(c)
				escaped = false
				continue
			}
			if c == '\\' {
				b.WriteRune(c)
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
				b.WriteRune(c)
				continue
			}
			if c > 127 {
				if c <= 0xffff {
					fmt.Fprintf(&b, "\\u%04x", c)
				} else {
					a, z := utf16.EncodeRune(c)
					fmt.Fprintf(&b, "\\u%04x\\u%04x", a, z)
				}
				continue
			}
			b.WriteRune(c)
			continue
		}
		b.WriteRune(c)
		if c == '"' {
			inString = true
		} else if c == ':' || c == ',' {
			b.WriteByte(' ')
		}
	}
	return b.String()
}
func stringValue(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
func (r *Renderer) Public(title, body string) string {
	return r.render("public-shell.html", "ZZONYXTITLEzz", Escape(title), "ZZONYXBODYzz", body)
}
func (r *Renderer) Status(online, total int) string {
	dot, title := "#ff7a70", "Нет связи"
	if total > 0 && online >= total {
		dot, title = "#41d8a0", "Все системы работают"
	} else if online > 0 {
		dot, title = "#e5c94d", "Частичные проблемы"
	}
	body := fmt.Sprintf(`<div class="wrap"><div class="card"><b><span style="display:inline-block;width:11px;height:11px;border-radius:50%%;background:%s;margin-right:9px"></span>%s</b><p>Нод онлайн: %d из %d.</p><p class="sub">Проверено %s · обновление раз в минуту.</p></div><footer>ONYX PANEL</footer></div>`, dot, title, online, total, time.Now().UTC().Format("02.01.2006 15:04 UTC"))
	return r.render("status-shell.html", "ZZONYXBODYzz", body)
}
