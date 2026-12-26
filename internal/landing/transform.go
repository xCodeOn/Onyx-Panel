// Package landing handles the legacy public landing-page editor. It operates
// on author-controlled HTML only, never on session state or private records.
package landing

import (
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const MaxHTMLBytes = 1024 * 1024

// Strict public policy: the caller must deliver it as an HTTP header, not rely
// on author-controlled meta tags. Use a separate public origin from admin UI
// if arbitrary custom HTML/JS authors are not trusted as administrators.
// An opaque sandbox origin is mandatory even on a shared hostname.
const PublicCSP = "sandbox allow-scripts; default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
const PreviewCSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'"
const PreviewSandbox = "allow-scripts"
const PreviewReferrerPolicy = "no-referrer"

//go:embed standard.html
var standardHTML string

func StandardHTML() string { return standardHTML }

type Preset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	HTML        string `json:"html"`
}

func StandardPreset() Preset {
	return Preset{"standard", "Стандартная заглушка", "Стартовая страница Onyx — то, что видно сразу после установки. Всегда доступна: изменить или удалить нельзя, можно применить заново.", standardHTML}
}
func ValidateHTML(source string) error {
	if strings.TrimSpace(source) == "" {
		return errors.New("HTML не может быть пустым")
	}
	if len(source) > MaxHTMLBytes {
		return errors.New("HTML превышает лимит 1 МБ")
	}
	return nil
}

type Publication struct {
	HTML    string `json:"html"`
	CSS     string `json:"css"`
	JS      string `json:"js"`
	CSSName string `json:"css_name"`
	JSName  string `json:"js_name"`
	Exists  bool   `json:"exists"`
}

var (
	srcRE       = regexp.MustCompile(`(?i)\bsrc\s*=`)
	typeRE      = regexp.MustCompile(`(?is)\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	headCloseRE = regexp.MustCompile(`(?i)</head\s*>`)
	htmlOpenRE  = regexp.MustCompile(`(?i)<html\b[^>]*>`)
	doctypeRE   = regexp.MustCompile(`(?i)^\s*<!doctype\b[^>]*>`)
	cssLinkRE   = regexp.MustCompile(`(?is)<link\b[^>]*\bhref\s*=\s*(?:"/(panel-site(?:-[a-f0-9]{12})?\.css)"|'/(panel-site(?:-[a-f0-9]{12})?\.css)')[^>]*>\s*`)
	jsLinkRE    = regexp.MustCompile(`(?is)<script\b[^>]*\bsrc\s*=\s*(?:"/(panel-site(?:-[a-f0-9]{12})?\.js)"|'/(panel-site(?:-[a-f0-9]{12})?\.js)')[^>]*>\s*</script\s*>\s*`)
	cssRefRE    = regexp.MustCompile(`(?i)/(panel-site(?:-[a-f0-9]{12})?\.css)`)
	jsRefRE     = regexp.MustCompile(`(?i)/(panel-site(?:-[a-f0-9]{12})?\.js)`)
	generatedRE = regexp.MustCompile(`^panel-site-[a-f0-9]{12}\.(css|js)$`)
)

func capture(m []string) string {
	for _, v := range m[1:] {
		if v != "" {
			return v
		}
	}
	return ""
}
func insertHead(doc, tag string) string {
	if loc := headCloseRE.FindStringIndex(doc); loc != nil {
		return doc[:loc[0]] + tag + doc[loc[0]:]
	}
	if loc := htmlOpenRE.FindStringIndex(doc); loc != nil {
		return doc[:loc[1]] + "<head>" + tag + "</head>" + doc[loc[1]:]
	}
	i := 0
	if loc := doctypeRE.FindStringIndex(doc); loc != nil {
		i = loc[1]
	}
	return doc[:i] + "<head>" + tag + "</head>" + doc[i:]
}
func assetName(body, ext string) string {
	sum := sha256.Sum256([]byte(body))
	return fmt.Sprintf("panel-site-%x.%s", sum[:6], ext)
}
func Externalize(source string) (Publication, error) {
	if e := ValidateHTML(source); e != nil {
		return Publication{}, e
	}
	styles, scripts, inline := []string{}, []string{}, []string{}
	rendered := rewriteRawBlocks(source, func(tag, attributes, body, whole string) string {
		if tag == "style" {
			css := strings.TrimSpace(body)
			if css == "" {
				return ""
			}
			styles = append(styles, css)
			if len(styles) == 1 {
				return `<link rel="stylesheet" href="/panel-site.css">`
			}
			return ""
		}
		if srcRE.MatchString(attributes) {
			return whole
		}
		kind := ""
		if tm := typeRE.FindStringSubmatch(attributes); tm != nil {
			kind = strings.ToLower(strings.TrimSpace(capture(tm)))
		}
		switch kind {
		case "", "module", "text/javascript", "application/javascript", "text/ecmascript", "application/ecmascript":
		default:
			return whole
		}
		code := strings.TrimSpace(body)
		if code == "" {
			return ""
		}
		scripts = append(scripts, code)
		if len(scripts) == 1 {
			return `<script src="/panel-site.js" defer></script>`
		}
		return ""
	})
	rendered = rewriteInlineStyles(rendered, func(v string) string {
		v = strings.TrimSpace(v)
		if v == "" {
			return ""
		}
		marker := fmt.Sprintf("onyx-%d", len(inline))
		inline = append(inline, `[data-onyx-style="`+marker+`"]{`+v+"}")
		return ` data-onyx-style="` + marker + `"`
	})
	if len(inline) > 0 {
		styles = append(styles, strings.Join(inline, "\n"))
	}
	p := Publication{Exists: true}
	if len(styles) > 0 {
		p.CSS = "/* Onyx Panel public CSS */\n" + strings.Join(styles, "\n\n")
		p.CSSName = assetName(p.CSS, "css")
	}
	if len(scripts) > 0 {
		p.JS = "/* Onyx Panel public JS */\n" + strings.Join(scripts, "\n\n")
		p.JSName = assetName(p.JS, "js")
	}
	var cssFound bool
	rendered, cssFound = rewriteAssetReferences(rendered, p.CSSName, p.JSName)
	if p.CSSName != "" && !cssFound {
		rendered = insertHead(rendered, `<link rel="stylesheet" href="/`+p.CSSName+`">`)
	}
	p.HTML = rendered
	return p, nil
}

// PreviewDocument must only be assigned to srcdoc of an iframe with exactly
// sandbox=allow-scripts, never inserted directly into the admin DOM.
func PreviewDocument(source string) (string, error) {
	if e := ValidateHTML(source); e != nil {
		return "", e
	}
	return `<meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="` + PreviewCSP + `">` + source, nil
}
func reference(re *regexp.Regexp, source string) string {
	m := re.FindStringSubmatch(source)
	if m == nil {
		return ""
	}
	return m[1]
}
func HydrateLegacy(source, css, javascript string) string {
	if css != "" {
		source = cssLinkRE.ReplaceAllStringFunc(source, func(s string) string { return "<style>\n" + css + "\n</style>" + trailingSpace(s) })
	}
	if javascript != "" {
		source = jsLinkRE.ReplaceAllStringFunc(source, func(s string) string { return "<script>\n" + javascript + "\n</script>" + trailingSpace(s) })
	}
	return source
}
func trailingSpace(s string) string {
	trim := strings.TrimRight(s, " \t\r\n\f\v")
	return s[len(trim):]
}
