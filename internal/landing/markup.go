package landing

import (
	"regexp"
	"strings"
)

var scriptEnd = regexp.MustCompile(`(?is)</script\s*>`)
var styleEnd = regexp.MustCompile(`(?is)</style\s*>`)

func space(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\f' || b == '\v'
}
func tagNameByte(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == ':' || b == '_'
}

// tag reads a single opening or closing tag, respecting quoted attribute data.
// It deliberately does not normalize markup or execute author text.
func tag(s string, i int) (end, nameEnd int, name string) {
	if i >= len(s) || s[i] != '<' {
		return 0, 0, ""
	}
	j := i + 1
	if j < len(s) && s[j] == '/' {
		j++
	}
	first := j
	for j < len(s) && tagNameByte(s[j]) {
		j++
	}
	if j == first {
		return 0, 0, ""
	}
	name = strings.ToLower(s[first:j])
	nameEnd = j
	var quote byte
	for ; j < len(s); j++ {
		b := s[j]
		if quote != 0 {
			if b == quote {
				quote = 0
			}
			continue
		}
		if b == '"' || b == '\'' {
			quote = b
			continue
		}
		if b == '>' {
			return j + 1, nameEnd, name
		}
	}
	return 0, 0, ""
}
func commentEnd(s string, i int) int {
	if !strings.HasPrefix(s[i:], "<!--") {
		return 0
	}
	j := strings.Index(s[i+4:], "-->")
	if j < 0 {
		return len(s)
	}
	return i + 4 + j + 3
}
func blockEnd(s string, name string, start int) (bodyEnd, end int) {
	var re *regexp.Regexp
	switch name {
	case "script":
		re = scriptEnd
	case "style":
		re = styleEnd
	default:
		return 0, 0
	}
	loc := re.FindStringIndex(s[start:])
	if loc == nil {
		return len(s), len(s)
	}
	return start + loc[0], start + loc[1]
}

// rewriteRawBlocks consumes complete script/style raw text in one pass so
// literal <style> inside JSON-LD or JS and commented markup stay unchanged.
func rewriteRawBlocks(source string, replace func(name, attrs, body, whole string) string) string {
	var out strings.Builder
	for i := 0; i < len(source); {
		off := strings.IndexByte(source[i:], '<')
		if off < 0 {
			out.WriteString(source[i:])
			break
		}
		j := i + off
		out.WriteString(source[i:j])
		i = j
		if e := commentEnd(source, i); e > 0 {
			out.WriteString(source[i:e])
			i = e
			continue
		}
		end, nameEnd, name := tag(source, i)
		if end == 0 {
			out.WriteByte(source[i])
			i++
			continue
		}
		if source[i+1] != '/' && (name == "script" || name == "style") {
			bodyEnd, finish := blockEnd(source, name, end)
			if bodyEnd == finish {
				out.WriteString(source[i:finish])
				i = finish
				continue
			}
			out.WriteString(replace(name, source[nameEnd:end-1], source[end:bodyEnd], source[i:finish]))
			i = finish
			continue
		}
		out.WriteString(source[i:end])
		i = end
	}
	return out.String()
}

// rewriteInlineStyles limits attribute extraction to actual opening tags,
// never JSON-LD, script text, comments, or arbitrary visible text.
func rewriteInlineStyles(source string, replace func(value string) string) string {
	var out strings.Builder
	for i := 0; i < len(source); {
		off := strings.IndexByte(source[i:], '<')
		if off < 0 {
			out.WriteString(source[i:])
			break
		}
		j := i + off
		out.WriteString(source[i:j])
		i = j
		if e := commentEnd(source, i); e > 0 {
			out.WriteString(source[i:e])
			i = e
			continue
		}
		end, nameEnd, name := tag(source, i)
		if end == 0 {
			out.WriteByte(source[i])
			i++
			continue
		}
		if source[i+1] == '/' {
			out.WriteString(source[i:end])
			i = end
			continue
		}
		if name == "script" || name == "style" {
			_, finish := blockEnd(source, name, end)
			out.WriteString(source[i:finish])
			i = finish
			continue
		}
		out.WriteString(source[i:nameEnd])
		out.WriteString(rewriteAttributes(source[nameEnd:end-1], replace))
		out.WriteByte('>')
		i = end
	}
	return out.String()
}
func rewriteAttributes(s string, replace func(string) string) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		start := i
		for i < len(s) && space(s[i]) {
			i++
		}
		nameStart := i
		for i < len(s) && !space(s[i]) && s[i] != '=' && s[i] != '/' {
			i++
		}
		if i == nameStart {
			if i < len(s) {
				i++
			}
			out.WriteString(s[start:i])
			continue
		}
		name := strings.ToLower(s[nameStart:i])
		nameEnd := i
		for i < len(s) && space(s[i]) {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			out.WriteString(s[start:nameEnd])
			i = nameEnd
			continue
		}
		i++
		for i < len(s) && space(s[i]) {
			i++
		}
		if i >= len(s) {
			out.WriteString(s[start:i])
			continue
		}
		if s[i] == '"' || s[i] == '\'' {
			quote := s[i]
			i++
			vstart := i
			for i < len(s) && s[i] != quote {
				i++
			}
			if i >= len(s) {
				out.WriteString(s[start:i])
				continue
			}
			value := s[vstart:i]
			i++
			if name == "style" && nameStart > start {
				out.WriteString(replace(value))
			} else {
				out.WriteString(s[start:i])
			}
			continue
		}
		for i < len(s) && !space(s[i]) {
			i++
		}
		out.WriteString(s[start:i])
	}
	return out.String()
}

// Generated links are rewritten only inside actual HTML resources. Preserve
// opaque JSON-LD strings and comments even when they mention old asset names.
func rewriteAssetReferences(source, cssName, jsName string) (string, bool) {
	var out strings.Builder
	cssFound := false
	for i := 0; i < len(source); {
		off := strings.IndexByte(source[i:], '<')
		if off < 0 {
			out.WriteString(source[i:])
			break
		}
		j := i + off
		out.WriteString(source[i:j])
		i = j
		if e := commentEnd(source, i); e > 0 {
			out.WriteString(source[i:e])
			i = e
			continue
		}
		end, _, name := tag(source, i)
		if end == 0 {
			out.WriteByte(source[i])
			i++
			continue
		}
		if source[i+1] == '/' {
			out.WriteString(source[i:end])
			i = end
			continue
		}
		if name == "script" || name == "style" {
			_, finish := blockEnd(source, name, end)
			end = finish
		}
		whole := source[i:end]
		var re *regexp.Regexp
		desired := ""
		switch name {
		case "script":
			re = jsLinkRE
			desired = jsName
		case "link":
			re = cssLinkRE
			desired = cssName
		}
		if re != nil {
			match := re.FindStringSubmatch(whole)
			if match != nil && match[0] == whole {
				old := capture(match)
				if desired != "" && (old == desired || old == "panel-site.css" || old == "panel-site.js") {
					if old != desired {
						whole = strings.ReplaceAll(whole, "/"+old, "/"+desired)
					}
					if name == "link" {
						cssFound = true
					}
				} else {
					whole = ""
					for end < len(source) && space(source[end]) {
						end++
					}
				}
			}
		}
		out.WriteString(whole)
		i = end
	}
	return out.String(), cssFound
}
