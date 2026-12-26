package ui

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type DashboardData struct {
	Metrics                 map[string]any
	Profiles, Subscriptions []map[string]any
	Traffic                 map[string]map[string]any
	Nodes                   map[string]any
	NodeSeries              []map[string]any
	NodeSummary             map[string]map[string]any
	Domain, Current         string
	Hours                   int
	Now                     time.Time
}

func obj(v any) map[string]any {
	switch m := v.(type) {
	case map[string]any:
		return m
	case map[string]map[string]any:
		result := make(map[string]any, len(m))
		for k, v := range m {
			result[k] = v
		}
		return result
	default:
		return nil
	}
}
func rows(v any) []map[string]any {
	if m, ok := v.([]map[string]any); ok {
		return m
	}
	a, _ := v.([]any)
	m := make([]map[string]any, 0, len(a))
	for _, v := range a {
		if r := obj(v); r != nil {
			m = append(m, r)
		}
	}
	return m
}
func stringsOf(v any) []string {
	if a, ok := v.([]string); ok {
		return a
	}
	a, _ := v.([]any)
	out := make([]string, 0, len(a))
	for _, v := range a {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}
func num(v any) float64 {
	if v == nil {
		return 0
	}
	var x float64
	switch t := v.(type) {
	case float64:
		x = t
	case int:
		x = float64(t)
	case int64:
		x = float64(t)
	case int32:
		x = float64(t)
	case uint:
		x = float64(t)
	case uint32:
		x = float64(t)
	case float32:
		x = float64(t)
	case uint64:
		x = float64(t)
	case json.Number:
		x, _ = t.Float64()
	case string:
		x, _ = strconv.ParseFloat(t, 64)
	}
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return 0
	}
	return x
}
func boolVal(v any) bool            { b, _ := v.(bool); return b }
func enabled(m map[string]any) bool { v, ok := m["enabled"]; return !ok || boolVal(v) }
func formatSize(v any) string {
	if v == nil {
		return "—"
	}
	n := math.Max(0, num(v))
	for _, u := range []string{"Б", "КБ", "МБ", "ГБ", "ТБ"} {
		if n < 1024 || u == "ТБ" {
			if u == "Б" {
				return fmt.Sprintf("%.0f %s", n, u)
			}
			return fmt.Sprintf("%.1f %s", n, u)
		}
		n /= 1024
	}
	return "—"
}
func duration(v any) string {
	if v == nil {
		return "—"
	}
	n := int64(math.Max(0, num(v)))
	if n >= 86400 {
		return fmt.Sprintf("%d д. %d ч.", n/86400, n%86400/3600)
	}
	return fmt.Sprintf("%d ч. %d мин.", n/3600, n%3600/60)
}
func sizeRate(v any) string {
	if v == nil {
		return "—"
	}
	return formatSize(v) + "/с"
}
func orString(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
func gauge(percent any, label, sub, color string) string {
	value := math.Min(100, math.Max(0, num(percent)))
	dash := 226.2 * (1 - value/100)
	display := "—"
	if percent != nil {
		display = fmt.Sprintf("%.0f%%", value)
	}
	return fmt.Sprintf(`<section class="card card-pad gauge-card"><div class="gauge"><svg width="86" height="86" viewBox="0 0 86 86" aria-hidden="true"><circle cx="43" cy="43" r="36" fill="none" stroke="var(--line)" stroke-width="8"/><circle cx="43" cy="43" r="36" fill="none" stroke="%s" stroke-width="8" stroke-linecap="round" stroke-dasharray="226.2" stroke-dashoffset="%.1f" transform="rotate(-90 43 43)"/><text x="43" y="47" text-anchor="middle" font-size="16" font-weight="600" font-family="JetBrains Mono,ui-monospace,monospace" fill="var(--text)">%s</text></svg><div class="gauge-meta"><div class="stat-label">%s</div><div class="gauge-sub">%s</div></div></div></section>`, color, dash, display, Escape(label), Escape(sub))
}
func avatar(name, seed string) string {
	letters := []rune{}
	for _, w := range strings.Fields(name) {
		for _, c := range w {
			letters = append(letters, unicode.ToUpper(c))
			break
		}
		if len(letters) == 2 {
			break
		}
	}
	if len(letters) == 2 && (letters[0] > 127 || letters[1] > 127) {
		letters = letters[:1]
	}
	initials := string(letters)
	if initials == "" {
		initials = "?"
	}
	h := fnv.New32a()
	h.Write([]byte(orString(seed, orString(name, initials))))
	colors := []string{"#2f6f5e", "#39496b", "#8a5a2b", "#6b4a8c", "#585d63", "#7a3b4f", "#2b6a7a", "#5c6236"}
	return fmt.Sprintf(`<span class="mini-avatar" style="background:%s">%s</span>`, colors[h.Sum32()%8], Escape(initials))
}

type clientRow struct {
	id, name     string
	protos       []string
	up, down     float64
	active       bool
	subscription bool
}

func aggregate(ids []string, traffic map[string]map[string]any, enabled bool, now float64) (up, down float64, active bool) {
	for _, id := range ids {
		m := traffic[id]
		up += math.Max(0, num(m["up"]))
		down += math.Max(0, num(m["down"]))
		age := now - num(m["last_change"])
		active = active || (enabled && boolVal(m["service_active"]) && age >= 0 && age <= 90)
	}
	return
}
func (d DashboardData) clients(now float64) []clientRow {
	rs := []clientRow{}
	for _, s := range d.Subscriptions {
		id := stringValue(s["id"])
		if id == "" || id == "primary" {
			continue
		}
		up, down, _ := aggregate(stringsOf(s["profile_ids"]), d.Traffic, enabled(s), now)
		ids := []string{}
		for _, p := range d.Profiles {
			if stringValue(p["subscription_id"]) == id && enabled(p) {
				ids = append(ids, stringValue(p["id"]))
			}
		}
		_, _, active := aggregate(ids, d.Traffic, enabled(s), now)
		node := d.NodeSummary[id]
		rs = append(rs, clientRow{id, stringValue(s["name"]), stringsOf(s["protocols"]), up + num(node["up"]), down + num(node["down"]), active || boolVal(node["active"]), true})
	}
	for _, p := range d.Profiles {
		id := stringValue(p["id"])
		if id == "" || id == "primary" || stringValue(p["subscription_id"]) != "" {
			continue
		}
		proto := orString(stringValue(p["protocol"]), "web")
		switch proto {
		case "web", "vless", "hysteria", "tuic", "mtproto", "awg20", "awg31":
		default:
			continue
		}
		up, down, active := aggregate([]string{id}, d.Traffic, enabled(p), now)
		rs = append(rs, clientRow{id, stringValue(p["name"]), []string{proto}, up, down, active, false})
	}
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].active != rs[j].active {
			return rs[i].active
		}
		return rs[i].up+rs[i].down > rs[j].up+rs[j].down
	})
	return rs
}
func (r *Renderer) clientGlances(rs []clientRow) string {
	var b strings.Builder
	b.WriteString(`<div class="dashboard-clients">`)
	if len(rs) == 0 {
		b.WriteString(`<p class="empty">Клиентов пока нет</p>`)
	}
	for _, t := range rs[:min(5, len(rs))] {
		sub := "Отдельная ссылка"
		if t.subscription {
			sub = "Подписка"
		}
		if len(t.protos) > 0 {
			sub = strings.ToUpper(strings.Join(t.protos[:min(2, len(t.protos))], " · "))
		}
		state := `<span class="quick-value">` + formatSize(t.up+t.down) + `</span>`
		if t.active {
			state = `<span class="badge on">онлайн</span>`
		}
		fmt.Fprintf(&b, `<a class="quick-client" href="%s/users#account-%s">%s<span class="quick-client-main"><b>%s</b><small>%s</small></span>%s</a>`, r.path, Escape(t.id), avatar(t.name, t.id), Escape(t.name), Escape(sub), state)
	}
	b.WriteString("</div>")
	return b.String()
}
func (r *Renderer) top(d DashboardData) string {
	var rs []clientRow
	for _, p := range d.Profiles {
		id := stringValue(p["id"])
		if id == "primary" {
			continue
		}
		t := d.Traffic[id]
		up, down := math.Max(0, num(t["up"])), math.Max(0, num(t["down"]))
		if up+down > 0 {
			rs = append(rs, clientRow{name: orString(stringValue(p["name"]), "?"), up: up, down: down})
		}
	}
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].up+rs[i].down > rs[j].up+rs[j].down })
	if len(rs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<section class="card card-flush span6 live-block" data-live-block="top"><div class="card-title"><div><h2>Топ по трафику</h2><p>за всё время наблюдения</p></div></div><div class="card-pad card-pad-rows">`)
	for _, t := range rs[:min(5, len(rs))] {
		fmt.Fprintf(&b, `<a class="quick-client" href="%s/users">%s<span class="quick-client-main"><b>%s</b><small>↑ %s · ↓ %s</small></span><span class="quick-value">%s</span></a>`, r.path, avatar(t.name, ""), Escape(t.name), formatSize(t.up), formatSize(t.down), formatSize(t.up+t.down))
	}
	b.WriteString("</div></section>")
	return b.String()
}
func (r *Renderer) DashboardBody(d DashboardData) string {
	now := d.Now
	if now.IsZero() {
		now = time.Now()
	}
	stamp := float64(now.Unix())
	switch d.Hours {
	case 1, 6, 24, 168, 720:
	default:
		d.Hours = 1
	}
	latest := obj(d.Metrics["latest"])
	fault := obj(d.Metrics["collector_error"])
	age := int(math.Max(0, stamp-num(latest["time"])))
	fresh := len(latest) > 0 && age <= 120
	if len(fault) > 0 && num(fault["time"]) >= num(latest["time"]) {
		fresh = false
	}
	trafficFresh := fresh && (latest["traffic_fresh"] == nil || boolVal(latest["traffic_fresh"]))
	health := ""
	if !fresh {
		reason := "Измерения VPS ещё не получены."
		if len(latest) > 0 {
			reason = "Измерения VPS не обновляются."
		}
		health = `<div class="note warning" role="status">` + reason + ` Проверьте сборщик через SSH: <code>systemctl status onyx-panel-metrics.service onyx-panel-metrics.timer</code>. Журнал: <code>journalctl -u onyx-panel-metrics.service -n 30 --no-pager</code>.</div>`
	} else if !trafficFresh {
		health = `<div class="note warning" role="status">Ресурсы VPS измеряются, но нет свежих счётчиков трафика. Проверьте через SSH: <code>systemctl status onyx-panel-traffic.service onyx-panel-traffic.timer</code>.</div>`
	}
	graph := r.chart(rows(d.Metrics["history"]), d.NodeSeries, d.Hours, stamp)
	speedUp, speedDown := "—", "—"
	if !trafficFresh {
		graph = `<div class="chart-empty">` + r.Icon("chart") + `<span>Нет свежих измерений<br>Диагностика сборщика указана выше</span></div>`
	} else {
		speedUp, speedDown = formatSize(latest["up_rate"]), formatSize(latest["down_rate"])
	}
	var legend strings.Builder
	for _, s := range d.NodeSeries {
		fmt.Fprintf(&legend, `<span class="legend-node" title="сплошная — приём · пунктир — отправка"><i style="background:%s"></i>%s</span>`, colorSafe(stringValue(s["color"])), Escape(stringValue(s["name"])))
	}
	var up, down, nodeUp, nodeDown float64
	for _, m := range d.Traffic {
		up += math.Max(0, num(m["up"]))
		down += math.Max(0, num(m["down"]))
	}
	for _, m := range d.NodeSummary {
		nodeUp += num(m["up"])
		nodeDown += num(m["down"])
	}
	services := obj(latest["services"])
	defs := [][4]string{{"xray", "Xray", "VLESS · Hysteria2 · TUIC", "modules"}, {"relay", "MTProto", "Telegram WEB Proxy", "chart"}, {"awg", "AmneziaWG", "протоколы 2.0 / 3.1", "route"}, {"openflux", "OpenFlux", "Yandex Docs", "link"}, {"caddy", "Caddy", "HTTPS", "nodes"}, {"panel", "Панель", "Onyx Panel", "grid"}}
	labels := map[string]string{"active": "active", "inactive": "down", "failed": "сбой", "activating": "старт", "deactivating": "стоп", "reloading": "reload", "unknown": "—"}
	var svc strings.Builder
	alive := 0
	for _, def := range defs {
		state := stringValue(obj(services[def[0]])["state"])
		class, label := "", "—"
		if fresh {
			label = orString(labels[state], orString(state, "—"))
			if state == "active" {
				class = "on"
				alive++
			}
		}
		fmt.Fprintf(&svc, `<div class="svc-row"><span class="svc-ico">%s</span><div class="svc-name"><b>%s</b><small>%s</small></div><span class="badge %s">%s</span></div>`, r.Icon(def[3]), def[1], Escape(def[2]), class, Escape(label))
	}
	var cpu, ram, xu any
	disk := "—"
	ramSub := "Нет измерений"
	if start := num(obj(services["xray"])["start_us"]); start > 0 && num(latest["uptime"]) > 0 {
		xu = math.Max(0, num(latest["uptime"])-start/1e6)
	}
	if fresh {
		cpu = latest["cpu"]
		if latest["ram_used"] != nil && num(latest["ram_total"]) > 0 {
			ram = num(latest["ram_used"]) / num(latest["ram_total"]) * 100
		}
		if latest["disk_used"] != nil && num(latest["disk_total"]) > 0 {
			disk = fmt.Sprintf("%.0f%%", num(latest["disk_used"])/num(latest["disk_total"])*100)
		}
		ramSub = formatSize(latest["ram_used"]) + " занято · диск " + disk
	}
	var loadValues []string
	switch values := latest["load"].(type) {
	case []any:
		for _, x := range values {
			loadValues = append(loadValues, fmt.Sprintf("%.2f", num(x)))
		}
	case []float64:
		for _, x := range values {
			loadValues = append(loadValues, fmt.Sprintf("%.2f", x))
		}
	}
	load := orString(strings.Join(loadValues, " / "), "—")
	cores := orString(stringValue(latest["cores"]), "—")
	coreLabel := "ядер"
	if latest["cores"] != nil {
		n := int(num(latest["cores"])) % 100
		if n < 11 || n > 14 {
			switch n % 10 {
			case 1:
				coreLabel = "ядро"
			case 2, 3, 4:
				coreLabel = "ядра"
			}
		}
	}
	gauges := gauge(cpu, "CPU · "+cores+" "+coreLabel, "нагрузка "+load, "var(--green)") + gauge(ram, "RAM · "+formatSize(latest["ram_total"]), ramSub, "var(--accent)")
	swap := formatSize(latest["swap_used"]) + " / " + formatSize(latest["swap_total"])
	if latest["swap_total"] != nil && num(latest["swap_total"]) == 0 {
		swap = "Не используется"
	}
	diskValue := "—"
	if num(latest["disk_total"]) > 0 {
		diskValue = formatSize(latest["disk_used"]) + " / " + formatSize(latest["disk_total"])
	}
	var details strings.Builder
	for _, f := range [][2]string{{"Время работы VPS", duration(latest["uptime"])}, {"Время работы Xray", duration(xu)}, {"Память Xray", formatSize(obj(services["xray"])["memory"])}, {"Подкачка", swap}, {"Диск", diskValue}, {"Нагрузка · 1/5/15 мин", load}} {
		fmt.Fprintf(&details, `<div class="detail-line"><span>%s</span><strong>%s</strong></div>`, f[0], Escape(f[1]))
	}
	var controls strings.Builder
	for i, n := range []int{1, 6, 24, 168, 720} {
		class := ""
		if n == d.Hours {
			class = "selected"
		}
		fmt.Fprintf(&controls, `<button data-range="%d" class="%s">%s</button>`, n, class, []string{"1 ч", "6 ч", "24 ч", "7 дн", "30 дн"}[i])
	}
	clients := d.clients(stamp)
	active := 0
	for _, t := range clients {
		if t.active {
			active++
		}
	}
	healthClass, healthLabel := "", "проверить"
	if fresh && alive == len(defs) {
		healthClass, healthLabel = "on", "стабильно"
	}
	nodesLabel := "не подключены"
	if len(rows(d.Nodes["nodes"])) > 0 {
		nodesLabel = "опрос раз в 15 секунд"
	}
	nodeTotal := "—"
	if len(d.NodeSummary) > 0 {
		nodeTotal = formatSize(nodeUp + nodeDown)
	}
	ageLabel := "Нет измерений"
	if len(latest) > 0 {
		ageLabel = fmt.Sprintf("%d с назад", age)
	}
	version := "VPS"
	if d.Current != "" {
		version = "v" + Escape(d.Current)
	}
	values := []string{health, Escape(d.Domain), controls.String(), speedUp, speedDown, formatSize(up + down + nodeUp + nodeDown), graph, legend.String(), gauges, strconv.Itoa(active), strconv.Itoa(len(clients)), r.path, r.clientGlances(clients), strconv.Itoa(alive), strconv.Itoa(len(defs)), healthClass, healthLabel, svc.String(), r.path, r.Icon("refresh"), nodesLabel, r.path, r.nodeGlances(rows(d.Nodes["nodes"])), r.top(d), version, details.String(), formatSize(up), formatSize(down), nodeTotal, ageLabel}
	pairs := make([]string, 0, len(values)*2)
	for i, v := range values {
		pairs = append(pairs, fmt.Sprintf("ZZONYXDASH%03dzz", i), v)
	}
	return r.render("dashboard-body.html", pairs...)
}
func colorSafe(s string) string {
	if len(s) == 7 && s[0] == '#' {
		if _, err := strconv.ParseUint(s[1:], 16, 24); err == nil {
			return s
		}
	}
	return "#788e99"
}
func plotLine(samples []map[string]any, key string, start, span, ceiling float64, color, extra string) string {
	segments := []string{}
	last := -1.0
	for _, p := range samples {
		if p[key] == nil {
			last = -1
			continue
		}
		x := 52 + (num(p["time"])-start)/span*738
		y := 184 - math.Min(1, math.Max(0, num(p[key]))/ceiling)*166
		prefix := "L"
		if last < 0 || num(p["time"])-last > 120 {
			prefix = "M"
		}
		segments = append(segments, fmt.Sprintf("%s%.1f,%.1f", prefix, x, y))
		last = num(p["time"])
	}
	return fmt.Sprintf(`<path d="%s" fill="none" stroke="%s" stroke-width="2" vector-effect="non-scaling-stroke"%s/>`, strings.Join(segments, " "), color, extra)
}
func (r *Renderer) chart(history, series []map[string]any, hours int, end float64) string {
	start := end - float64(hours*3600)
	points := []map[string]any{}
	count := 0
	minTime := end
	ceiling := 1.0
	for _, p := range history {
		t := num(p["time"])
		if t < start || t > end {
			continue
		}
		points = append(points, p)
		if p["up_rate"] != nil && p["down_rate"] != nil {
			count++
			minTime = math.Min(minTime, t)
			ceiling = math.Max(ceiling, math.Max(num(p["up_rate"]), num(p["down_rate"])))
		}
	}
	nodeSamples := map[string][]map[string]any{}
	hasNodes := false
	for _, s := range series {
		id := stringValue(s["id"])
		valid := 0
		for _, q := range rows(s["points"]) {
			t := num(q["time"])
			if t < start || t > end {
				continue
			}
			nodeSamples[id] = append(nodeSamples[id], q)
			minTime = math.Min(minTime, t)
			if q["down"] != nil || q["up"] != nil {
				valid++
				ceiling = math.Max(ceiling, math.Max(num(q["up"]), num(q["down"])))
			}
		}
		hasNodes = hasNodes || valid >= 2
	}
	if count < 2 && !hasNodes {
		return `<div class="chart-empty">` + r.Icon("chart") + `<span>История ещё накапливается<br>Первые точки появятся примерно через минуту</span></div>`
	}
	start = math.Max(start, minTime-15)
	span := math.Max(60, end-start)
	ceiling *= 1.15
	var grid, paths, ticks strings.Builder
	for i := 0; i < 4; i++ {
		f := float64(i)
		fmt.Fprintf(&grid, `<line x1="52" y1="%.1f" x2="790" y2="%.1f" stroke="var(--line)"/><text x="45" y="%.1f" text-anchor="end">%s</text>`, 18+f*55.3, 18+f*55.3, 22+f*55.3, formatSize(ceiling*(1-f/3)))
	}
	paths.WriteString(plotLine(points, "up_rate", start, span, ceiling, "var(--accent)", ""))
	paths.WriteString(plotLine(points, "down_rate", start, span, ceiling, "var(--amber)", ""))
	for _, s := range series {
		if len(rows(s["points"])) == 0 {
			continue
		}
		samples := nodeSamples[stringValue(s["id"])]
		color := colorSafe(stringValue(s["color"]))
		paths.WriteString(plotLine(samples, "down", start, span, ceiling, color, ""))
		paths.WriteString(plotLine(samples, "up", start, span, ceiling, color, ` stroke-dasharray="4 3" opacity=".7"`))
	}
	stamp := "15:04"
	if hours > 24 {
		stamp = "02.01"
	}
	for i := 0; i < 4; i++ {
		anchor := "middle"
		if i == 0 {
			anchor = "start"
		} else if i == 3 {
			anchor = "end"
		}
		fmt.Fprintf(&ticks, `<text x="%d" y="210" text-anchor="%s">%s</text>`, 52+i*246, anchor, time.Unix(int64(start+float64(i)*span/3), 0).UTC().Format(stamp))
	}
	return `<svg viewBox="0 0 810 220" role="img" aria-label="Скорость трафика прокси за выбранный период">` + grid.String() + paths.String() + ticks.String() + "</svg>"
}

const nodeGlancesScript = `<script>
(()=>{const root=document.querySelector('[data-live-block="nodes"]');if(!root)return;
const store=new Set;
try{const saved=sessionStorage.getItem('onyx-nodes-expanded');if(saved)JSON.parse(saved).forEach(k=>store.add(k))}catch(e){}
function apply(){root.querySelectorAll('.node-glance').forEach(el=>{const on=store.has(el.dataset.nodeKey||'');el.classList.toggle('expanded',on);const h=el.querySelector('.node-glance-head');if(h)h.setAttribute('aria-expanded',on?'true':'false')})}
function toggle(card){const key=card.dataset.nodeKey||'';if(store.has(key))store.delete(key);else store.add(key);try{sessionStorage.setItem('onyx-nodes-expanded',JSON.stringify([...store]))}catch(e){}apply()}
root.addEventListener('click',e=>{const head=e.target.closest('.node-glance-head');if(head)toggle(head.closest('.node-glance'))});
root.addEventListener('keydown',e=>{if(e.key!=='Enter'&&e.key!==' ')return;const head=e.target.closest('.node-glance-head');if(head){e.preventDefault();toggle(head.closest('.node-glance'))}});
new MutationObserver(apply).observe(root,{childList:true});
apply();
})();
</script>`

func (r *Renderer) nodeGlances(nodes []map[string]any) string {
	var b strings.Builder
	b.WriteString(`<div class="dashboard-nodes">`)
	if len(nodes) == 0 {
		fmt.Fprintf(&b, `<p class="empty">Ноды не подключены — вся подписка обслуживается этой панелью. <a href="%s/nodes">Подключить ноду →</a></p>`, r.path)
	}
	activeTotal, userTotal := 0, 0
	upTotal, downTotal := 0.0, 0.0
	labels := map[string]string{"vless": "VLESS", "hysteria": "Hysteria2", "tuic": "TUIC 5"}
	for _, n := range nodes {
		code := strings.ToLower(stringValue(n["country_code"]))
		if len(code) != 2 || code[0] < 'a' || code[0] > 'z' || code[1] < 'a' || code[1] > 'z' {
			code = "un"
		}
		flag := fmt.Sprintf(`<img src="%s/__flag/%s.svg" alt="%s" width="48" height="36">`, r.path, code, countryFlag(code))
		key := Escape(stringValue(n["url"]))
		location := stringValue(n["location"])
		country := stringValue(n["country_name"])
		title := Escape(orString(location, orString(country, stringValue(n["url"]))))
		sub := Escape(country)
		if location != "" {
			sub = key
		}
		if v := stringValue(n["version"]); v != "" {
			sub += " · v" + Escape(v)
		}
		users := rows(n["users"])
		active := 0
		for _, u := range users {
			if boolVal(u["active"]) {
				active++
			}
		}
		activeTotal += active
		userTotal += len(users)
		badge, body := "", ""
		if !boolVal(n["online"]) {
			body = `<p class="node-glance-error">` + Escape(orString(stringValue(n["error"]), "Нода не отвечает.")) + "</p>"
			badge = `<span class="badge">Нет данных</span>`
		} else {
			rates, totals := obj(n["rates"]), obj(n["totals"])
			upTotal += num(rates["up"])
			downTotal += num(rates["down"])
			class, label := "", "Без трафика"
			if active > 0 {
				class, label = "on", "Онлайн"
			}
			badge = fmt.Sprintf(`<span class="badge %s">%s</span>`, class, label)
			var usersHTML strings.Builder
			for _, u := range users[:min(6, len(users))] {
				class := ""
				if boolVal(u["active"]) {
					class = " on"
				}
				proto := stringValue(u["protocol"])
				fmt.Fprintf(&usersHTML, `<div class="node-user%s"><i></i><span>%s · %s</span><small>%s</small></div>`, class, Escape(stringValue(u["name"])), Escape(stringValue(u["device"])), Escape(orString(labels[proto], proto)))
			}
			if len(users) > 6 {
				fmt.Fprintf(&usersHTML, `<div class="node-user more"><span>+%d подключений</span></div>`, len(users)-6)
			}
			if len(users) == 0 {
				usersHTML.WriteString(`<p class="node-users-empty">Профили этой панели на ноде не активированы</p>`)
			}
			body = fmt.Sprintf(`<div class="node-glance-stats"><div><span>↓ Получение</span><b>%s</b></div><div><span>↑ Отправка</span><b>%s</b></div><div><span>Трафик ноды</span><b>%s</b></div><div><span>Пользователи</span><b>%d из %d</b></div></div><div class="node-glance-users">%s</div>`, sizeRate(rates["down"]), sizeRate(rates["up"]), formatSize(num(totals["up"])+num(totals["down"])), active, len(users), usersHTML.String())
		}
		fmt.Fprintf(&b, `<div class="node-glance" data-node-key="%s"><div class="node-glance-head" role="button" tabindex="0" aria-expanded="false" aria-label="Развернуть ноду %s"><span class="node-flag">%s</span><div class="node-glance-name"><strong>%s</strong><small>%s</small></div>%s<span class="node-glance-chevron" aria-hidden="true">%s</span></div><div class="node-glance-body">%s</div></div>`, key, title, flag, title, sub, badge, r.Icon("chevron-down"), body)
	}
	b.WriteString("</div>")
	if len(nodes) > 0 {
		up, down := "—", "—"
		if upTotal != 0 {
			up = sizeRate(upTotal)
		}
		if downTotal != 0 {
			down = sizeRate(downTotal)
		}
		fmt.Fprintf(&b, `<p class="note">Суммарно по нодам: ↓ %s · ↑ %s · %d активных подключений из %d. Активность — передача данных за последние 90 секунд.</p>`, down, up, activeTotal, userTotal)
	}
	b.WriteString(nodeGlancesScript)
	return b.String()
}
