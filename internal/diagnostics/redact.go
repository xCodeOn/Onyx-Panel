package diagnostics

import (
	"regexp"
	"strings"
	"unicode"
)

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(?:vless|vmess|trojan|ss|ssconf|hysteria2|hy2|tuic|socks5?|wireguard|awg)://[^\s"'<>]+`),
	regexp.MustCompile(`\b(?:onyxnode1_|onx_|ghp_|github_pat_)[a-zA-Z0-9_-]+`),
	regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9_+/=.-]+`),
	regexp.MustCompile(`(?i)(?:["']?(?:password|passwd|passphrase|private[_ -]?key|preshared[_ -]?key|api[_ -]?key|secret|token|authorization|cookie|session|csrf|subscription[_ -]?url|access[_ -]?key)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}]+)`),
	regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`),
	regexp.MustCompile(`(?i)https?://[^\s"'<>]+\?(?:[^\s"'<>]+)`),
	regexp.MustCompile(`(?i)https?://[^\s"'<>]*@[^\s"'<>]+`),
}
var ansi = regexp.MustCompile("\\x1b\\[[0-?]*[ -/]*[@-~]")

// RedactLog strips controls (including terminal escapes) and known secret forms.
// It is deliberately conservative; arbitrary unlabeled secrets can never be
// completely identified, so only administrators may access logs.
func RedactLog(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = ansi.ReplaceAllString(s, "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			if r == '\t' {
				return ' '
			}
			return -1
		}
		return r
	}, s)
	if len(s) > 16384 {
		return "[строка журнала превышает лимит]"
	}
	for _, p := range secretPatterns {
		s = p.ReplaceAllString(s, "[СЕКРЕТ СКРЫТ]")
	}
	if strings.Contains(s, "-----BEGIN ") || strings.Contains(s, "-----END ") {
		return "[секретный блок скрыт]"
	}
	return s
}

type redactor struct{ private bool }

func (r *redactor) line(s string) string {
	if strings.Contains(s, "-----BEGIN ") {
		r.private = true
	}
	if r.private {
		if strings.Contains(s, "-----END ") {
			r.private = false
		}
		return "[секретный блок скрыт]"
	}
	return RedactLog(s)
}
