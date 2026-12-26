// Package protocols implements side-effect-free state transitions and
// configuration serialization for the Onyx control plane. Callers must validate
// configs with the external protocol service and commit state transactionally.
package protocols

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Object retains unknown legacy JSON fields during migration.
type Object = map[string]any

func clone(data Object) (Object, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	var result Object
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	err = dec.Decode(&result)
	if result == nil && err == nil {
		result = Object{}
	}
	return result, err
}

func object(v any) (Object, bool) { x, ok := v.(map[string]any); return x, ok && x != nil }
func array(v any) ([]any, bool) {
	switch x := v.(type) {
	case []any:
		return x, true
	case []string:
		r := make([]any, len(x))
		for i, v := range x {
			r[i] = v
		}
		return r, true
	case []int:
		r := make([]any, len(x))
		for i, v := range x {
			r[i] = v
		}
		return r, true
	case []Object:
		r := make([]any, len(x))
		for i, v := range x {
			r[i] = v
		}
		return r, true
	default:
		return nil, false
	}
}
func value(o Object, k string, fallback any) any {
	if v, ok := o[k]; ok {
		return v
	}
	return fallback
}
func truth(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case json.Number:
		f, e := x.Float64()
		return e == nil && f != 0
	case Object:
		return len(x) > 0
	default:
		if a, ok := array(v); ok {
			return len(a) > 0
		}
		return true
	}
}
func stringValue(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	default:
		return fmt.Sprint(x)
	}
}
func str(v any) string {
	if !truth(v) {
		return ""
	}
	return stringValue(v)
}
func integer(v any) (int, error) {
	switch x := v.(type) {
	case int:
		return x, nil
	case int64:
		n := int(x)
		if int64(n) == x {
			return n, nil
		}
	case bool:
		if x {
			return 1, nil
		}
		return 0, nil
	case string:
		return strconv.Atoi(strings.TrimSpace(x))
	case json.Number:
		if n, e := x.Int64(); e == nil {
			return integer(n)
		}
		if n, e := x.Float64(); e == nil {
			return integer(n)
		}
	case float64:
		if !math.IsNaN(x) && !math.IsInf(x, 0) && x >= float64(math.MinInt64) && x < float64(math.MaxInt64) {
			return int(x), nil
		}
	}
	return 0, fmt.Errorf("invalid integer")
}
func runeSlice(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
