package ui

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

var quality = regexp.MustCompile(`q\s*=\s*([0-9.]+)`)

func NegotiateLanguage(header string) string {
	tag := ""
	q := -1.0
	for _, p := range strings.Split(header, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		t, params, ok := strings.Cut(p, ";")
		score := 1.0
		if ok {
			score = 0
			if v := quality.FindStringSubmatch(params); len(v) > 1 {
				score, _ = strconv.ParseFloat(v[1], 64)
			}
		}
		if score > q {
			q = score
			tag = strings.ToLower(strings.TrimSpace(t))
		}
	}
	if tag == "" || strings.HasPrefix(tag, "ru") {
		return "ru"
	}
	return "en"
}

type phrase struct {
	key   []rune
	value string
}
type rule struct {
	pattern     *regexp.Regexp
	replacement string
}

var translation struct {
	sync.Once
	dict  map[string]string
	first map[rune][]phrase
	rules []rule
}
var cyr = regexp.MustCompile(`[а-яёА-ЯЁ]`)
var run = regexp.MustCompile(`[а-яёА-ЯЁ][а-яёА-ЯЁ0-9 \t.,;:!?%…«»()\-—–№+/=*]*`)
var beforeDigit = regexp.MustCompile(`(активна до|до)\s+([0-9])`)
var group = regexp.MustCompile(`\\([0-9])`)

func initializeTranslation() {
	translation.first = make(map[rune][]phrase)
	data, _ := files.ReadFile("assets/translation.json")
	if err := json.Unmarshal(data, &translation.dict); err != nil {
		panic(err)
	}
	for k, v := range translation.dict {
		chars := []rune(k)
		if len(chars) > 0 {
			translation.first[chars[0]] = append(translation.first[chars[0]], phrase{chars, v})
		}
	}
	for r := range translation.first {
		sort.Slice(translation.first[r], func(i, j int) bool { return len(translation.first[r][i].key) > len(translation.first[r][j].key) })
	}
	var rules [][]string
	data, _ = files.ReadFile("assets/translation-rules.json")
	if err := json.Unmarshal(data, &rules); err != nil {
		panic(err)
	}
	for _, item := range rules[2:] {
		pattern := strings.ReplaceAll(item[0], `\ `, " ")
		repl := group.ReplaceAllString(item[1], "$${$1}")
		translation.rules = append(translation.rules, rule{regexp.MustCompile(pattern), repl})
	}
}
func word(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) }
func translateRun(s string) string {
	if v, ok := translation.dict[s]; ok {
		return v
	}
	stripped := strings.TrimSpace(s)
	if v, ok := translation.dict[stripped]; ok {
		return s[:len(s)-len(strings.TrimLeftFunc(s, unicode.IsSpace))] + v + s[len(strings.TrimRightFunc(s, unicode.IsSpace)):]
	}
	rs := []rune(s)
	var b strings.Builder
	for i := 0; i < len(rs); {
		found := false
		if i == 0 || !word(rs[i-1]) {
			for _, p := range translation.first[rs[i]] {
				n := len(p.key)
				if n > len(rs)-i || (i+n < len(rs) && word(rs[i+n])) {
					continue
				}
				eq := true
				for j, k := range p.key {
					if rs[i+j] != k {
						eq = false
						break
					}
				}
				if eq {
					b.WriteString(p.value)
					i += n
					found = true
					break
				}
			}
		}
		if !found {
			b.WriteRune(rs[i])
			i++
		}
	}
	return b.String()
}
func Translate(lang, s string) string {
	if lang != "en" || !cyr.MatchString(s) {
		return s
	}
	translation.Do(initializeTranslation)
	// Python lookbehind/lookahead do not exist in RE2; explicit boundary handling.
	var b strings.Builder
	last := 0
	for _, m := range beforeDigit.FindAllStringSubmatchIndex(s, -1) {
		if m[0] > 0 {
			prefix := []rune(s[:m[0]])
			if word(prefix[len(prefix)-1]) {
				continue
			}
		}
		b.WriteString(s[last:m[0]])
		if s[m[2]:m[3]] == "активна до" {
			b.WriteString("active until ")
		} else {
			b.WriteString("up to ")
		}
		b.WriteString(s[m[4]:m[5]])
		last = m[1]
	}
	b.WriteString(s[last:])
	s = b.String()
	for _, r := range translation.rules {
		s = r.pattern.ReplaceAllString(s, r.replacement)
	}
	return run.ReplaceAllStringFunc(s, translateRun)
}
func TranslateHTML(lang, s string) string {
	if lang != "en" || !cyr.MatchString(s) {
		return s
	}
	return Translate(lang, strings.ReplaceAll(s, `<html lang="ru"`, `<html lang="en"`))
}
func TranslateJSON(lang string, v any) any {
	switch t := v.(type) {
	case string:
		return Translate(lang, t)
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, v := range t {
			m[k] = TranslateJSON(lang, v)
		}
		return m
	case []any:
		a := make([]any, len(t))
		for i, v := range t {
			a[i] = TranslateJSON(lang, v)
		}
		return a
	default:
		return v
	}
}
