package metrics

import (
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"math"
	"sort"
	"time"
)

var rollupKeys = []string{"up_rate", "down_rate", "cpu"}

func average(points []store.Document, stamp int64, includeCount bool) store.Document {
	point := store.Document{"time": stamp}
	if includeCount {
		point["samples"] = len(points)
	}
	for _, key := range rollupKeys {
		n := 0
		sum := 0.0
		peak := math.Inf(-1)
		for _, p := range points {
			if v, ok := number(p[key]); ok {
				n++
				sum += v
				peak = math.Max(peak, v)
			}
		}
		point[key] = nil
		if n > 0 {
			point[key] = math.RoundToEven(sum/float64(n)*100) / 100
			if includeCount && key == "cpu" {
				point["cpu_max"] = math.RoundToEven(peak*10) / 10
			}
		}
	}
	return point
}
func groupHourly(history []any, from, before int64) map[int64][]store.Document {
	groups := map[int64][]store.Document{}
	for _, v := range history {
		p := store.Object(v)
		ts := store.Integer(p["time"])
		if p != nil && ts >= from && ts < before {
			h := ts / 3600 * 3600
			groups[h] = append(groups[h], p)
		}
	}
	return groups
}

// RollHourly emits complete hourly aggregates only. The old collector froze
// an hour as soon as its third sample arrived, producing inaccurate graphs;
// this recomputes retained completed hours and keeps older rollups intact.
// Current-hour samples stay in history and are rendered as a live tail.
func RollHourly(previous, history []any, now time.Time) []any {
	hour := now.Unix() / 3600 * 3600
	cutoff := hour - 30*86400
	points := map[int64]store.Document{}
	for _, v := range previous {
		p := store.Object(v)
		t := store.Integer(p["time"])
		if p != nil && t >= cutoff && t < hour {
			points[t/3600*3600] = p
		}
	}
	// Avoid replacing a previously complete old aggregate with an incomplete
	// edge hour at the beginning of the 24h raw history retention.
	from := (now.Unix() - 86400 + 3599) / 3600 * 3600
	for h, samples := range groupHourly(history, from, hour) {
		if len(samples) >= 3 {
			points[h] = average(samples, h+3599, true)
		}
	}
	keys := []int64{}
	for h := range points {
		keys = append(keys, h)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	if len(keys) > 721 {
		keys = keys[len(keys)-721:]
	}
	out := make([]any, 0, len(keys))
	for _, h := range keys {
		out = append(out, points[h])
	}
	return out
}
func RangeSeries(data store.Document, hours int, now time.Time) []any {
	if hours < 0 {
		hours = 0
	}
	if hours > 720 {
		hours = 720
	}
	cutoff := now.Unix() - int64(hours)*3600
	result := []any{}
	if hours <= 24 {
		for _, v := range store.Array(data["history"]) {
			if p := store.Object(v); p != nil && store.Integer(p["time"]) >= cutoff {
				result = append(result, p)
			}
		}
		return result
	}
	for _, v := range store.Array(data["rollup"]) {
		if p := store.Object(v); p != nil && store.Integer(p["time"]) >= cutoff && store.Integer(p["time"]) <= now.Unix() {
			result = append(result, p)
		}
	}
	hour := now.Unix() / 3600 * 3600
	tail := []store.Document{}
	for _, v := range store.Array(data["history"]) {
		p := store.Object(v)
		if p != nil && store.Integer(p["time"]) >= max(cutoff, hour) && store.Integer(p["time"]) <= now.Unix() {
			tail = append(tail, p)
		}
	}
	if len(tail) >= 2 {
		result = append(result, average(tail, now.Unix(), false))
	}
	return result
}
