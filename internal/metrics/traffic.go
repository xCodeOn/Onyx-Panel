package metrics

import (
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"sort"
	"time"
)

func TrafficInfo(traffic store.Document, id string, now time.Time) store.Document {
	item := store.Object(traffic[id])
	up, down := counters(item)
	last := nonnegative(item["last_change"])
	service := store.Boolean(item["service_active"])
	return store.Document{"up": up, "down": down, "total": saturatingAdd(up, down), "last": last, "active": service && last > 0 && now.Unix()-last <= 90, "service": service}
}
func ClientTotals(traffic store.Document, subs, users []any) store.Document {
	totals := store.Document{}
	for _, v := range subs {
		s := store.Object(v)
		id := store.String(s["id"])
		if id == "" {
			continue
		}
		var total int64
		for _, p := range store.Array(s["profile_ids"]) {
			up, down := counters(traffic[store.String(p)])
			total = saturatingAdd(total, saturatingAdd(up, down))
		}
		totals[id] = total
	}
	for _, v := range users {
		u := store.Object(v)
		id := store.String(u["id"])
		if id == "" || id == "primary" || store.Boolean(u["subscription_id"]) {
			continue
		}
		up, down := counters(traffic[id])
		totals[id] = saturatingAdd(up, down)
	}
	return totals
}
func AppendTrafficHistory(doc, totals store.Document, now time.Time) {
	nowS := now.Unix()
	points := []any{}
	for _, v := range store.Array(doc["points"]) {
		p := store.Object(v)
		ts := store.Integer(p["ts"])
		if p != nil && ts >= nowS-30*3600 && ts < nowS {
			points = append(points, p)
		}
	}
	points = append(points, store.Document{"ts": nowS, "totals": totals})
	if len(points) > 360 {
		points = points[len(points)-360:]
	}
	daily := store.Document{}
	cutoff := now.UTC().AddDate(0, 0, -40).Format("2006-01-02")
	for k, v := range store.Object(doc["daily"]) {
		if store.Object(v) != nil && k >= cutoff {
			daily[k] = v
		}
	}
	daily[now.UTC().Format("2006-01-02")] = totals
	doc["points"] = points
	doc["daily"] = daily
}
func Sparkline(id string, points []any) []int64 {
	if len(points) < 2 {
		return []int64{}
	}
	type entry struct{ ts, v int64 }
	series := []entry{}
	for _, p := range points {
		d := store.Object(p)
		if d != nil {
			series = append(series, entry{store.Integer(d["ts"]), nonnegative(store.Object(d["totals"])[id])})
		}
	}
	if len(series) < 2 {
		return []int64{}
	}
	prev := series[0]
	buckets := map[int64]int64{}
	for _, cur := range series[1:] {
		diff := max(0, cur.v-prev.v)
		h := cur.ts / 3600
		buckets[h] = saturatingAdd(buckets[h], diff)
		prev = cur
	}
	keys := []int64{}
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	if len(keys) > 24 {
		keys = keys[len(keys)-24:]
	}
	result := make([]int64, 0, len(keys))
	for _, k := range keys {
		result = append(result, buckets[k])
	}
	return result
}
