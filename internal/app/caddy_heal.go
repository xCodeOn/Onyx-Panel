package app

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

var healDomain = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
var healRoute = regexp.MustCompile(`^/[^\s{}]+/\*$`)

type caddyLine struct {
	start, end, depth int
	words             []string
}

func caddyLines(raw string) ([]caddyLine, error) {
	if len(raw) == 0 || len(raw) > 2<<20 || strings.ContainsRune(raw, 0) {
		return nil, errors.New("invalid Caddy source")
	}
	var out []caddyLine
	depth := 0
	offset := 0
	for _, line := range strings.SplitAfter(raw, "\n") {
		if line == "" {
			continue
		}
		words := []string{}
		var word strings.Builder
		var quote byte
		escaped := false
		flush := func() {
			if word.Len() > 0 {
				words = append(words, word.String())
				word.Reset()
			}
		}
		for i := 0; i < len(line); i++ {
			ch := line[i]
			if quote != 0 {
				word.WriteByte(ch)
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == quote {
					quote = 0
				}
				continue
			}
			switch ch {
			case '"', '`':
				quote = ch
				word.WriteByte(ch)
			case '#':
				if word.Len() == 0 {
					i = len(line)
				} else {
					word.WriteByte(ch)
				}
			case ' ', '\t', '\r', '\n':
				flush()
			default:
				word.WriteByte(ch)
			}
		}
		if quote != 0 {
			return nil, errors.New("unsupported multiline Caddy token")
		}
		flush()
		if len(words) > 0 {
			out = append(out, caddyLine{offset, offset + len(line), depth, words})
			for _, w := range words {
				if strings.HasPrefix(w, "<<") {
					return nil, errors.New("unsupported Caddy heredoc")
				}
				switch w {
				case "{":
					depth++
				case "}":
					depth--
					if depth < 0 {
						return nil, errors.New("unbalanced Caddy source")
					}
				}
			}
		}
		offset += len(line)
	}
	if depth != 0 {
		return nil, errors.New("unbalanced Caddy source")
	}
	return out, nil
}
func caddyWords(a []string, b ...string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func RenderHealedCaddy(raw, domain, prefix string) (string, bool, error) {
	if !healDomain.MatchString(domain) || !strings.Contains(domain, ".") || !panelPathPattern.MatchString(prefix) {
		return "", false, errors.New("invalid Caddy route identity")
	}
	current := prefix + "/*"
	known := map[string]bool{current: true, "/onyx-api/*": true, "/onyx-sub/*": true, "/onyx-invite/*": true, "/wpp-sub/*": true, "/wpp-api/*": true}
	lines, e := caddyLines(raw)
	if e != nil {
		return "", false, e
	}
	start, end := -1, -1
	for i, l := range lines {
		if l.depth == 0 && len(l.words) == 2 && l.words[1] == "{" && (strings.EqualFold(l.words[0], domain) || strings.EqualFold(l.words[0], "https://"+domain)) {
			if start != -1 {
				return "", false, errors.New("ambiguous Caddy site")
			}
			start = i
			for j := i + 1; j < len(lines); j++ {
				if lines[j].depth == 1 && caddyWords(lines[j].words, "}") {
					end = j
					break
				}
			}
		}
	}
	if start < 0 || end <= start {
		return "", false, errors.New("Caddy panel site missing")
	}
	type span struct{ start, end int }
	var cuts []span
	seen := map[string]bool{}
	anchor := -1
	var indent string
	for i := start + 1; i < end; i++ {
		l := lines[i]
		if l.depth != 1 {
			continue
		}
		if len(l.words) > 0 && l.words[0] == "import" {
			return "", false, errors.New("Caddy site includes unmanaged imports")
		}
		if caddyWords(l.words, "reverse_proxy", "127.0.0.1:8080", "{") {
			if anchor != -1 {
				return "", false, errors.New("ambiguous Caddy relay anchor")
			}
			anchor = l.start
			indent = raw[l.start:l.end]
			indent = indent[:len(indent)-len(strings.TrimLeft(indent, " \t"))]
			continue
		}
		if len(l.words) < 2 || (l.words[0] != "handle" && l.words[0] != "handle_path") {
			continue
		}
		route := l.words[1]
		exact := i+2 < end && caddyWords(l.words, "handle", route, "{") && healRoute.MatchString(route) && lines[i+1].depth == 2 && caddyWords(lines[i+1].words, "reverse_proxy", "127.0.0.1:8090") && lines[i+2].depth == 2 && caddyWords(lines[i+2].words, "}")
		if exact {
			// Do not erase administrator comments within a candidate block.
			text := raw[l.start:lines[i+2].end]
			if strings.Contains(text, "#") {
				exact = false
			}
		}
		if !exact {
			if route == current || route == prefix {
				return "", false, errors.New("panel route conflicts with unmanaged Caddy route")
			}
			continue
		}
		if !known[route] || seen[route] {
			cuts = append(cuts, span{l.start, lines[i+2].end})
		} else {
			seen[route] = true
		}
		i += 2
	}
	if !seen[current] && anchor < 0 {
		return "", false, errors.New("Caddy relay anchor missing")
	}
	if len(cuts) == 0 && seen[current] {
		return raw, false, nil
	}
	var b strings.Builder
	cursor := 0
	inserted := false
	emit := func(to int) {
		if !seen[current] && !inserted && anchor >= cursor && anchor <= to {
			b.WriteString(raw[cursor:anchor])
			b.WriteString(indent + "handle " + current + " {\n" + indent + "    reverse_proxy 127.0.0.1:8090\n" + indent + "}\n\n")
			cursor = anchor
			inserted = true
		}
		b.WriteString(raw[cursor:to])
		cursor = to
	}
	for _, cut := range cuts {
		emit(cut.start)
		cursor = cut.end
	}
	emit(len(raw))
	candidate := b.String()
	if _, e = caddyLines(candidate); e != nil {
		return "", false, e
	}
	return candidate, true, nil
}

// HealCaddyRoute shares the same lock, journal and rollback implementation as
// panel-path changes, but may only touch Caddy. It never restarts the panel.
func (f *FixtureSystem) HealCaddyRoute(ctx context.Context, domain string) error {
	return f.locks(func() error {
		if e := f.recoverLocked(ctx); e != nil {
			return e
		}
		if j, e := f.loadJob(); e == nil && (j.Phase == "pending" || j.Phase == "running") {
			return errors.New("system restart already pending")
		} else if e != nil && !os.IsNotExist(e) {
			return e
		}
		if f.Runtime == nil {
			return unavailableSystem()
		}
		raw, mode, exists, owner, e := readSystemOwned(f.Root, systemCaddy)
		if e != nil || !exists {
			return errors.New("Caddy configuration unavailable")
		}
		unit, _, exists, e := readSystemFile(f.Root, systemUnit)
		if e != nil || !exists {
			return errors.New("panel service configuration unavailable")
		}
		expected := "Environment=ONYX_PANEL_PATH=" + f.Prefix
		found := 0
		for _, line := range strings.Split(string(unit), "\n") {
			if strings.HasPrefix(line, "Environment=ONYX_PANEL_PATH=") {
				if line != expected {
					return errors.New("panel path changed")
				}
				found++
			}
		}
		if found != 1 {
			return errors.New("panel path not uniquely configured")
		}
		candidate, changed, e := RenderHealedCaddy(string(raw), domain, f.Prefix)
		if e != nil {
			return e
		}
		if !changed {
			if verifier, ok := f.Runtime.(interface {
				VerifyCaddyRoute(context.Context, string) error
			}); ok {
				if verifier.VerifyCaddyRoute(ctx, f.Prefix) == nil {
					return nil
				}
			}
		}
		if validator, ok := f.Runtime.(interface {
			ValidateCaddyRollback(context.Context, []byte) error
		}); ok {
			if e := validator.ValidateCaddyRollback(ctx, raw); e != nil {
				return errors.New("original Caddy configuration cannot be safely restored")
			}
		}
		r := SystemRequest{Kind: "caddy-heal", Target: domain, OldPath: f.Prefix}
		state := SystemState{Prefix: f.Prefix}
		files := []systemFile{{Path: systemCaddy, Before: raw, After: []byte(candidate), BeforeMode: mode, AfterMode: mode, BeforeExists: true, AfterExists: true, BeforeOwner: owner, AfterOwner: owner}}
		plan := SystemPlan{Request: r, Before: state, After: state, Files: []SystemCandidate{{Path: systemCaddy, Data: []byte(candidate), Exists: true, Mode: mode}}}
		return f.applyLocked(ctx, plan, files, "")
	})
}
func (a *App) CaddyHealJob() workers.Task {
	f, ok := a.cfg.System.(*FixtureSystem)
	if !ok || f.Runtime == nil {
		return nil
	}
	return func(ctx context.Context, _ time.Time) error { return f.HealCaddyRoute(ctx, a.cfg.Domain) }
}

// NativeCaddyHostJobs can be merged into worker dependencies with explicit
// certificate source (the served-leaf PEM path is deployment configuration).
func (a *App) NativeCaddyHostJobs(source workers.CertificateExpiry, deps workers.Dependencies) map[string]workers.Task {
	jobs := map[string]workers.Task{}
	if job := a.CaddyHealJob(); job != nil {
		jobs["heal_caddy_route"] = job
	}
	if source != nil && (deps.Bell != nil || deps.Telegram != nil) {
		watch := workers.CertWatch{DataPath: a.cfg.Paths.Data, Domain: a.cfg.Domain, Source: source, Bell: deps.Bell, Telegram: deps.Telegram}
		jobs["cert_watch"] = watch.Task
	}
	return jobs
}
