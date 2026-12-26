package ui

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

func (r *Renderer) networkRender(name string, values ...string) string {
	p := make([]string, 0, len(values)*2)
	for i, v := range values {
		p = append(p, fmt.Sprintf("ZZONYXSET%03dzz", i), v)
	}
	return r.render(name+".html", p...)
}
func countryFlag(code string) string {
	code = strings.ToUpper(code)
	if len(code) != 2 || code == "UN" || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return "🌐"
	}
	return string([]rune{rune(code[0]-'A') + 0x1f1e6, rune(code[1]-'A') + 0x1f1e6})
}
func (r *Renderer) flagImage(code string) string {
	code = strings.ToLower(code)
	if len(code) != 2 || code[0] < 'a' || code[0] > 'z' || code[1] < 'a' || code[1] > 'z' {
		code = "un"
	}
	return fmt.Sprintf(`<img src="%s/__flag/%s.svg" alt="%s" width="48" height="36">`, r.path, code, countryFlag(code))
}
func (r *Renderer) countryOptions(local map[string]any) string {
	var countries [][2]string
	json.Unmarshal([]byte(r.templates["node-countries.json"]), &countries)
	current := strings.ToUpper(val(local, "country_code", "UN"))
	found := false
	for _, c := range countries {
		if c[0] == current {
			found = true
			break
		}
	}
	if !found {
		countries = append(countries[:1], append([][2]string{{current, orString(stringValue(local["country_name"]), current)}}, countries[1:]...)...)
	}
	var b strings.Builder
	for _, c := range countries {
		title := c[1]
		if c[0] == current && stringValue(local["country_name"]) != "" {
			title = stringValue(local["country_name"])
		}
		fmt.Fprintf(&b, `<option value="%s" data-country-name="%s" %s>%s %s</option>`, Escape(c[0]), Escape(title), selected(c[0] == current), countryFlag(c[0]), Escape(title))
	}
	return b.String()
}
func (r *Renderer) Nodes(nodes []map[string]any, local map[string]any, connectionToken, csrf string) string {
	c := token(csrf)
	var cards strings.Builder
	for _, n := range nodes {
		id := Escape(stringValue(n["id"]))
		cards.WriteString(r.networkRender("node_card", id, r.flagImage(val(n, "country_code", "UN")), Escape(val(n, "name", "Локация")), Escape(val(n, "country_name", "Сервер")), id, c, r.Icon("refresh"), flagClass(enabled(n)), id, choose(enabled(n), "Подключена", "Отключена"), r.Icon("link"), Escape(stringValue(n["url"])), id, Escape(val(n, "version", "—")), id, r.path, c, id))
	}
	if cards.Len() == 0 {
		cards.WriteString(`<div class="nodes-empty"><span>` + r.Icon("nodes") + `</span><h3>Здесь появятся ваши локации</h3><p>Установите Onyx Panel на другом VPS и вставьте его Node API token в форму выше.</p></div>`)
	}
	n := len(nodes) + 1
	word := "локаций"
	if n%10 == 1 && n%100 != 11 {
		word = "локация"
	} else if n%10 >= 2 && n%10 <= 4 && !(n%100 >= 12 && n%100 <= 14) {
		word = "локации"
	}
	country := val(local, "country_name", "Сервер")
	city := orString(stringValue(local["name"]), country)
	return r.networkRender("nodes_ui", strconv.Itoa(n), word, r.flagImage(val(local, "country_code", "UN")), Escape(city), Escape(country), r.path, c, Escape(country), r.countryOptions(local), Escape(val(local, "name", "Основная локация")), r.Icon("link"), Escape(connectionToken), Escape(connectionToken), r.Icon("copy"), r.Icon("nodes"), r.path, c, strconv.Itoa(len(nodes)), cards.String(), r.render("node_add_script.html"), r.render("node_state_script.html"))
}
func (r *Renderer) Routing(routing, warp, reality map[string]any, domain, csrf string) string {
	ready := stringValue(warp["private_key"]) != ""
	pill, status := "не настроен", "WARP не настроен. Зарегистрируйте устройство Cloudflare или вставьте конфиг от wgcf."
	buttons := r.templates["routing_ui-warp_buttons.html"]
	if ready {
		pill = "настроен"
		status = "Туннель зарегистрирован — нажмите «Проверить выход», чтобы увидеть IP Cloudflare."
		buttons = r.templates["routing_ui-warp-on.html"]
		if ip := stringValue(warp["exit_ip"]); ip != "" {
			pill = "выход " + ip
			status = "Выходной IP: " + Escape(ip)
			if t := num(warp["checked_at"]); t > 0 && time.Now().Unix() >= int64(t) {
				status += " · проверено " + duration(time.Now().Unix()-int64(t)) + " назад"
			}
		}
	}
	chip := func(key string) string {
		return r.render("routing-chip-"+key+".html", "ZZONYXCHIPSzz", Escape(strings.Join(stringsOf(routing[key]), ",")))
	}
	realityOn := boolVal(reality["enabled"])
	port := int(num(reality["port"]))
	if port <= 0 {
		port = 2053
	}
	dest := orString(stringValue(reality["dest"]), "www.wildberries.ru:443")
	rp, rs, primary, enableLabel, selftest, disable := "выключен", "Укажите порт и сайт-маску из белого списка оператора, затем включите. Ссылки появятся в подписках автоматически.", "primary", "Включить", "", ""
	if realityOn {
		rp = "включён · порт " + strconv.Itoa(port)
		rs = "Маска: " + Escape(dest) + " · Reality-ссылки добавлены в подписки vless-клиентов."
		primary = ""
		enableLabel = "Включить заново (новые ключи)"
		selftest = `<button type="button" data-reality-action="selftest">Проверить подключение</button>`
		disable = `<button type="button" class="danger" data-reality-action="disable">Отключить</button>`
	}
	block := boolVal(routing["block_torrents"])
	return r.networkRender("routing_ui", r.Icon("refresh"), r.templates["routing_ui-banner.html"], chip("direct_ips"), chip("direct_domains"), chip("ipv4_domains"), Escape(pill), status, buttons, rp, rs, strconv.Itoa(port), Escape(dest), primary, "", enableLabel, selftest, disable, strconv.FormatBool(block), choose(block, "Выключить блокировку торрентов", "Включить блокировку торрентов"), r.render("routing_js.html", "ZZONYXCSRFzz", token(csrf)))
}
func CascadeState(item map[string]any) map[string]any {
	on, pending := boolVal(item["enabled"]), boolVal(item["pending"])
	state, class := "Выключен", ""
	if on {
		if boolVal(item["carries"]) {
			state, class = "Передаёт трафик", "on"
		} else if stringValue(item["mode"]) == "all" {
			state, class = "В резерве", "warn"
		} else if len(stringsOf(item["users"])) == 0 {
			state = "Клиенты не выбраны"
		} else {
			state, class = "Перекрыт другим каскадом", "warn"
		}
	}
	job := ""
	if pending {
		job = `<span class="cascade-latency">Выполняется: проверка и применение конфигурации…</span>`
	} else if err := stringValue(item["op_error"]); err != "" {
		job = `<span class="cascade-latency err">Не удалось применить: ` + Escape(err) + "</span>"
	}
	check := obj(item["last_check"])
	when := ""
	if n := num(check["checked_at"]); n > 0 {
		when = " · " + time.Unix(int64(n), 0).Format("02.01.2006 15:04")
	}
	checkHTML := `<span class="cascade-latency" data-check>Ещё не проверялся</span>`
	if boolVal(check["ok"]) {
		exit := ""
		if ip := stringValue(check["exit_ip"]); ip != "" {
			exit = " · выход " + Escape(ip)
		}
		checkHTML = fmt.Sprintf(`<span class="cascade-latency ok" data-check>Проверка пройдена · %d мс%s%s</span>`, int(num(check["ms"])), exit, when)
	} else if msg := stringValue(check["message"]); msg != "" {
		checkHTML = `<span class="cascade-latency err" data-check>Проверка не прошла: ` + Escape(msg) + when + "</span>"
	}
	speed := obj(item["speed"])
	speedHTML := ""
	when = ""
	if n := num(speed["checked_at"]); n > 0 {
		when = " · " + time.Unix(int64(n), 0).Format("02.01.2006 15:04")
	}
	if boolVal(speed["ok"]) {
		speedHTML = fmt.Sprintf(`<span class="cascade-latency ok">↓ %s Мбит/с · %s c%s</span>`, Escape(stringValue(speed["mbps"])), Escape(stringValue(speed["seconds"])), when)
	} else if msg := stringValue(speed["message"]); msg != "" {
		speedHTML = `<span class="cascade-latency err">Замер не удался: ` + Escape(msg) + when + "</span>"
	}
	return map[string]any{"id": item["id"], "state_text": state, "state_class": class, "switch_checked": strconv.FormatBool(on), "switch_title": choose(on, "Отключить каскад", "Включить каскад"), "check_html": checkHTML, "job_html": job, "pending": pending, "speed_html": speedHTML}
}
func (r *Renderer) Cascade(items, users []map[string]any, csrf, domain string, failover bool) string {
	var cards strings.Builder
	c := token(csrf)
	for _, it := range items {
		id, name := stringValue(it["id"]), Escape(stringValue(it["name"]))
		view := CascadeState(it)
		on := boolVal(it["enabled"])
		mode := val(it, "mode", "all")
		var clients strings.Builder
		for _, u := range users {
			proto := stringValue(u["protocol"])
			uid := stringValue(u["id"])
			if uid == "" || (proto != "vless" && proto != "hysteria") || !enabled(u) {
				continue
			}
			name := orString(stringValue(u["name"]), uid)
			initial := "•"
			if chars := []rune(strings.TrimSpace(name)); len(chars) > 0 {
				initial = strings.ToUpper(string(chars[0]))
			}
			fmt.Fprintf(&clients, `<label class="cascade-client"><span class="client-initial" aria-hidden="true">%s</span><span class="cascade-client-name" title="%s">%s</span><span class="pill proto-%s">%s</span><input type="checkbox" name="users" value="%s"%s></label>`, Escape(initial), Escape(name), Escape(name), proto, choose(proto == "vless", "VLESS", "Hysteria2"), Escape(uid), choose(contains(stringsOf(it["users"]), uid), " checked", ""))
		}
		userBlock := `<div class="cascade-clients" data-users-block><p class="sub">VLESS и Hysteria2 клиентов нет. Создайте их в разделе «Пользователи».</p></div>`
		if clients.Len() > 0 {
			userBlock = `<div class="cascade-clients" data-users-block><div class="cascade-clients-head"><b>Клиенты</b><span class="cascade-count" data-users-count></span><span class="cascade-clients-tools"><button type="button" data-users-all>Все</button><button type="button" data-users-none>Снять</button></span></div><div class="cascade-clients-grid">` + clients.String() + "</div></div>"
		}
		cards.WriteString(r.networkRender("cascade_card", Escape(id), strconv.Itoa(intBool(boolVal(it["pending"]))), name, Escape(stringValue(it["transport"])), Escape(stringValue(it["address"])), Escape(val(it, "port", "443")), stringValue(view["state_class"]), stringValue(view["state_text"]), r.Icon("refresh"), r.Icon("chart"), r.path, hidden(c, "id", id, "operation", choose(on, "disable", "enable")), name, stringValue(view["switch_checked"]), stringValue(view["switch_title"]), r.path, name, hidden(c, "id", id), name, r.Icon("trash"), stringValue(view["check_html"]), stringValue(view["speed_html"]), stringValue(view["job_html"]), hidden(c, "id", id), checked(mode == "all"), r.Icon("cascade"), checked(mode == "users"), r.Icon("users"), userBlock))
	}
	if cards.Len() == 0 {
		cards.WriteString(`<section class="card empty">Каскадов нет. Вставьте vless:// ключ клиента верхней панели — трафик этой панели начнёт выходить через неё.</section>`)
	}
	note := ""
	if failover {
		note = `<span class="failover-note">Автопереключение следит за активным каскадом «Все»: два неудачных пинга подряд — клиенты автоматически уходят на резервный каскад, событие приходит в Telegram, если настроен.</span>`
	}
	return r.networkRender("cascade_ui", strconv.FormatBool(failover), r.render("cascade_ui-help_note.html", "ZZONYXDOMAINzz", Escape(domain)), note, cards.String(), r.render("cascade_ui-add_dialog.html", "ZZONYXCSRFzz", c), r.render("cascade_js.html", "ZZONYXCSRFzz", c))
}

// NodeLiveBlock renders the same live card fragment consumed by the original nodes-state polling script.
func (r *Renderer) NodeLiveBlock(snapshot map[string]any, uptime any) string {
	if !enabled(snapshot) {
		return `<p class="node-live-note">Нода отключена в этой панели.</p>`
	}
	if !boolVal(snapshot["online"]) {
		msg := stringValue(snapshot["error"])
		class := "warn"
		if strings.Contains(msg, "не отвечает") {
			class = "err"
		}
		return fmt.Sprintf(`<p class="node-live-note %s">%s</p>`, class, Escape(orString(msg, "Нода не отвечает.")))
	}
	rates, totals := obj(snapshot["rates"]), obj(snapshot["totals"])
	users := rows(snapshot["users"])
	active := 0
	for _, u := range users {
		if boolVal(u["active"]) {
			active++
		}
	}
	var items strings.Builder
	for _, u := range users[:min(3, len(users))] {
		class := ""
		if boolVal(u["active"]) {
			class = ` class="on"`
		}
		fmt.Fprintf(&items, `<span%s><i></i>%s · %s</span>`, class, Escape(stringValue(u["name"])), Escape(stringValue(u["device"])))
	}
	if len(users) > 3 {
		fmt.Fprintf(&items, `<span class="more">+%d</span>`, len(users)-3)
	}
	userLine := `<p class="node-live-note">Профили этой панели на ноде не активированы.</p>`
	if len(users) > 0 {
		userLine = `<div class="node-live-users">` + items.String() + "</div>"
	}
	ping, up := "—", "—"
	if n := num(snapshot["latency_ms"]); n > 0 {
		ping = fmt.Sprintf("%d мс", int(n))
	}
	if uptime != nil {
		up = fmt.Sprintf("%d%%", int(num(uptime)))
	}
	body := fmt.Sprintf(`<div class="node-live-stats"><div><span>↓ Сейчас</span><b>%s</b></div><div><span>↑ Сейчас</span><b>%s</b></div><div><span>Трафик</span><b>%s</b></div><div><span>Активны</span><b>%d из %d</b></div><div><span>Пинг</span><b>%s</b></div><div><span>Аптайм 24ч</span><b>%s</b></div></div>%s`, sizeRate(rates["down"]), sizeRate(rates["up"]), formatSize(num(totals["up"])+num(totals["down"])), active, len(users), ping, up, userLine)
	if boolVal(snapshot["outdated"]) {
		body += fmt.Sprintf(`<p class="node-live-note warn">Нода на версии %s — обновите Onyx Panel на ноде: SSH → onyx-panel-update.</p>`, Escape(orString(stringValue(snapshot["version"]), "?")))
	}
	return body
}
