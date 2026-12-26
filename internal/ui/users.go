package ui

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type UsersData struct {
	DashboardData
	CSRF  string
	Links map[string]string
	// Link resolves the actual provisioned access from a stored profile; it may
	// also be called for each MTProto device with its individual secret.
	Link                     func(map[string]any) string
	RealityLinks             map[string]string
	Expiry                   map[string]int64
	LimitGB                  map[string]int64
	MonthlyUsed              map[string]int64
	Sparks                   map[string][]int64
	Plans, Invites, OpenFlux []map[string]any
	Trial                    map[string]any
	WarpReady                bool
	WarpIDs                  map[string]bool
}

var protocolLabels = map[string]string{"web": "WEB Proxy", "vless": "VLESS XHTTP", "hysteria": "Hysteria2", "tuic": "TUIC 5", "mtproto": "MTProto", "awg20": "AWG 2.0", "awg31": "AWG 3.1", "openflux": "OpenFlux"}

func hidden(csrf string, fields ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<input type="hidden" name="csrf" value="%s">`, token(csrf))
	for i := 0; i+1 < len(fields); i += 2 {
		fmt.Fprintf(&b, `<input type="hidden" name="%s" value="%s">`, Escape(fields[i]), Escape(fields[i+1]))
	}
	return b.String()
}
func stateBadge(active, enabled bool) string {
	class, label := "", "Нет трафика"
	if !enabled {
		label = "Отключена"
	} else if active {
		class, label = "on", "Передаёт трафик"
	}
	return fmt.Sprintf(`<span class="badge %s">%s</span>`, class, label)
}
func clientProtocols(ps []string) string {
	var b strings.Builder
	b.WriteString(`<div class="pills">`)
	for _, p := range ps {
		fmt.Fprintf(&b, `<span class="pill proto-%s">%s</span>`, Escape(p), Escape(orString(protocolLabels[p], p)))
	}
	b.WriteString("</div>")
	return b.String()
}
func qrAttr(endpoint, name, link string, ps []string, kind string, userPort int) string {
	labels := []string{}
	for _, p := range ps {
		labels = append(labels, orString(protocolLabels[p], p))
	}
	proto := ""
	if len(ps) == 1 {
		proto = ps[0]
	}
	host := ""
	var port any = 443
	if u, err := url.Parse(link); err == nil {
		host = u.Hostname()
		if p, err := strconv.Atoi(u.Port()); err == nil {
			port = p
		}
		if proto == "web" || proto == "mtproto" {
			host = orString(u.Query().Get("server"), host)
		}
		if proto == "mtproto" {
			if p, err := strconv.Atoi(u.Query().Get("port")); err == nil {
				port = p
			}
		}
	}
	if proto == "web" || proto == "openflux" || kind == "subscription" {
		port = nil
	}
	if proto == "awg20" || proto == "awg31" {
		host = ""
		port = userPort
		if m := regexp.MustCompile(`(?m)^Endpoint\s*=\s*([^:\s]+):(\d+)\s*$`).FindStringSubmatch(link); len(m) > 2 {
			host = m[1]
			port, _ = strconv.Atoi(m[2])
		}
	}
	// JSON is escaped again for quoted attribute; no user values enter JS source.
	info, _ := json.Marshal(struct {
		Name      string `json:"name"`
		Link      string `json:"link"`
		Protocols string `json:"protocols"`
		Kind      string `json:"kind"`
		Host      string `json:"host"`
		Port      any    `json:"port"`
		Web       bool   `json:"web"`
		Openflux  bool   `json:"openflux"`
	}{name, link, strings.Join(labels, " · "), kind, host, port, proto == "web" || proto == "mtproto", proto == "openflux"})
	return `data-qr="` + Escape(endpoint) + `" data-qr-info="` + Escape(string(info)) + `"`
}

type userItem struct {
	clientRow
	source                  map[string]any
	kind, link, qr          string
	enabled                 bool
	created, expires, limit int64
	devices, maxDevices     int
	port                    int
}

func (d UsersData) items(r *Renderer) []userItem {
	now := d.Now
	if now.IsZero() {
		now = time.Now()
	}
	stamp := float64(now.Unix())
	var all []userItem
	for _, s := range d.Subscriptions {
		id := stringValue(s["id"])
		if id == "" || id == "primary" {
			continue
		}
		up, down, _ := aggregate(stringsOf(s["profile_ids"]), d.Traffic, enabled(s), stamp)
		var ids []string
		for _, p := range d.Profiles {
			if stringValue(p["subscription_id"]) == id && enabled(p) {
				ids = append(ids, stringValue(p["id"]))
			}
		}
		_, _, active := aggregate(ids, d.Traffic, enabled(s), stamp)
		node := d.NodeSummary[id]
		devices := 0
		for _, dev := range rows(s["devices"]) {
			if !boolVal(dev["revoked"]) {
				devices++
			}
		}
		link := d.Links[id]
		if link == "" && d.Domain != "" && stringValue(s["token"]) != "" {
			link = "https://" + d.Domain + "/onyx-sub/" + url.PathEscape(stringValue(s["token"]))
		}
		all = append(all, userItem{clientRow: clientRow{id, stringValue(s["name"]), stringsOf(s["protocols"]), up + num(node["up"]), down + num(node["down"]), active || boolVal(node["active"]), true}, source: s, kind: "subscription", link: link, qr: r.path + "/subscription-qr?id=" + url.QueryEscape(id), enabled: enabled(s), created: int64(num(s["created_at"])), expires: d.Expiry[id], limit: d.LimitGB[id], devices: devices, maxDevices: int(num(s["max_devices"]))})
	}
	for _, p := range d.Profiles {
		id := stringValue(p["id"])
		if id == "" || id == "primary" || stringValue(p["subscription_id"]) != "" {
			continue
		}
		proto := orString(stringValue(p["protocol"]), "web")
		if protocolLabels[proto] == "" || proto == "openflux" {
			continue
		}
		up, down, active := aggregate([]string{id}, d.Traffic, enabled(p), stamp)
		link := d.Links[id]
		if link == "" && d.Link != nil {
			link = d.Link(p)
		}
		// Empty link remains visible as absent; no invented credentials.
		port := int(num(p["backend_port"]))
		if port <= 0 {
			port = 443
		}
		qp := 443
		if proto == "hysteria" || proto == "mtproto" {
			qp = port
		}
		qr := fmt.Sprintf("%s/__qr?secret=%s&protocol=%s&port=%d", r.path, url.QueryEscape(stringValue(p["secret"])), url.QueryEscape(proto), qp)
		if strings.HasPrefix(proto, "awg") {
			qr = r.path + "/__qr?id=" + url.QueryEscape(id)
		}
		devices, maxDevices := 0, 0
		if proto == "mtproto" {
			devices = len(stringsOf(p["device_secrets"]))
			if devices == 0 {
				devices = 1
			}
			maxDevices = devices
		}
		all = append(all, userItem{clientRow: clientRow{id, stringValue(p["name"]), []string{proto}, up, down, active, false}, source: p, kind: "direct", link: link, qr: qr, enabled: enabled(p), created: int64(num(p["created_at"])), expires: d.Expiry[id], limit: d.LimitGB[id], port: port, devices: devices, maxDevices: maxDevices})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].created < all[j].created })
	return all
}
func intBool(b bool) int {
	if b {
		return 1
	}
	return 0
}
func (r *Renderer) userRow(d UsersData, t userItem) string {
	name, id := Escape(t.name), Escape(t.id)
	hint := "Отдельная ссылка"
	if t.subscription {
		hint = "Без привязки"
	}
	if t.maxDevices > 0 {
		hint = "HWID"
	}
	used := "—"
	kindLabel := "Отдельная ссылка"
	if t.subscription {
		kindLabel = "Подписка"
		used = "Без лимита"
	}
	if t.maxDevices > 0 {
		used = fmt.Sprintf("%d / %d", t.devices, t.maxDevices)
	}
	total := t.up + t.down
	share, rest := 0.0, 0.0
	if total > 0 {
		share = t.up / total * 100
		rest = 100 - share
	}
	badge := stateBadge(t.active, t.enabled)
	exp := ""
	if t.expires > 0 {
		class := ""
		now := d.Now
		if now.IsZero() {
			now = time.Now()
		}
		if t.expires < now.Unix() {
			class = " expired"
		}
		exp = fmt.Sprintf(`<span class="pill expiry-pill%s" title="Автоотключение доступа">до %s</span>`, class, time.Unix(t.expires, 0).Format("02.01.2006"))
	}
	var acts strings.Builder
	if d.WarpReady && (contains(t.protos, "vless") || contains(t.protos, "hysteria")) {
		class := ""
		on := d.WarpIDs[t.id]
		if on {
			class = " on"
		}
		fmt.Fprintf(&acts, `<button type="button" class="icon-btn warp-btn%s" data-warp="%s" aria-pressed="%t" aria-label="Выход через WARP — %s" title="Выход через WARP">%s</button>`, class, id, on, name, r.Icon("warp"))
	}
	fmt.Fprintf(&acts, `<button class="icon-btn" %s aria-label="QR — %s" title="QR">%s</button><button class="icon-btn" data-copy="%s" aria-label="Скопировать — %s" title="Копировать">%s</button><button class="icon-btn" data-open-client="%s" aria-label="Настройки — %s" title="Настройки">%s</button>`, qrAttr(t.qr, t.name, t.link, t.protos, t.kind, t.port), name, r.Icon("qr"), Escape(t.link), name, r.Icon("copy"), id, name, r.Icon("edit"))
	route, fields := "delete-user", hidden(d.CSRF, "id", t.id)
	if t.subscription {
		route, fields = "subscription-action", hidden(d.CSRF, "id", t.id, "operation", "delete")
	}
	fmt.Fprintf(&acts, `<form method="post" action="%s/%s" data-confirm="Удалить клиента %s и его ключи?">%s<button class="icon-btn danger" aria-label="Удалить — %s" title="Удалить">%s</button></form>`, r.path, route, name, fields, name, r.Icon("trash"))
	ava := strings.Replace(avatar(t.name, t.id), `class="mini-avatar"`, `class="client-initial mini-avatar" aria-hidden="true"`, 1)
	state := fmt.Sprintf(`<button class="access-switch" type="button" role="switch" aria-label="Доступ — %s" aria-checked="%t" data-state="%s" data-kind="%s" ></button>`, name, t.enabled, id, t.kind)
	var pills strings.Builder
	pills.WriteString(clientProtocols(t.protos))
	if ns := stringsOf(d.NodeSummary[t.id]["nodes"]); len(ns) > 0 {
		pills.WriteString(`<div class="node-pills">`)
		for _, n := range ns {
			fmt.Fprintf(&pills, `<span class="pill node-pill">%s</span>`, Escape(n))
		}
		pills.WriteString("</div>")
	}
	return fmt.Sprintf(`<tr data-client data-id="%s" data-kind="%s" data-protocols="%s" data-name="%s" data-enabled="%d" data-active="%d" data-created="%d" data-traffic="%d" data-link="%s"><td class="select-col"><input type="checkbox" data-select-client aria-label="Выбрать — %s" ></td><td class="client-name" data-label="Клиент"><div class="client-identity">%s<div><strong>%s</strong><small>%s</small>%s%s</div></div></td><td class="state-col" data-label="Доступ">%s</td><td class="activity-col" data-label="Активность">%s</td><td class="protocol-col" data-label="Протоколы">%s</td><td class="traffic-cell" data-label="Трафик"><b>%s</b><small>↑ %s · ↓ %s</small><div class="traffic-split" title="Доля отправки и получения, не лимит"><i class="up" style="width:%.2f%%"></i><i class="down" style="width:%.2f%%"></i></div><div class="limit-wrap">%s</div></td><td class="hwid-cell" data-label="Устройства">%s<small>%s</small></td><td class="actions-col" data-label="Действия"><div class="row-actions">%s</div></td></tr>`, id, t.kind, Escape(strings.Join(t.protos, " ")), name, intBool(t.enabled), intBool(t.active), t.created, int64(total), Escape(t.link), name, ava, name, kindLabel, badge, exp, state, badge, pills.String(), formatSize(total), formatSize(t.up), formatSize(t.down), share, rest, limitBar(d.MonthlyUsed[t.id], t.limit)+spark(d.Sparks[t.id]), used, hint, acts.String())
}
func contains(a []string, s string) bool {
	for _, v := range a {
		if v == s {
			return true
		}
	}
	return false
}
func (r *Renderer) clientDialog(d UsersData, t userItem) string {
	id, name, link := Escape(t.id), Escape(t.name), Escape(t.link)
	badge := stateBadge(t.active, t.enabled)
	var b strings.Builder
	fmt.Fprintf(&b, `<dialog class="client-detail" id="client-%s"><div class="dialog-head"><h2>Профиль клиента</h2><button data-close-dialog aria-label="Закрыть профиль">×</button></div><article class="account" id="account-%s" data-account data-kind="%s" data-name="%s">`, id, id, t.kind, Escape(strings.ToLower(t.name)))
	iconKey := "users"
	if t.subscription {
		iconKey = "link"
	}
	fmt.Fprintf(&b, `<div class="account-head"><div class="identity"><div class="avatar">%s</div><div><h3>%s</h3><div class="pills">`, r.Icon(iconKey), name)
	if t.subscription {
		b.WriteString(`<span class="pill">Подписка</span>`)
		for _, p := range t.protos {
			label := orString(protocolLabels[p], p)
			if p == "vless" {
				label = "VLESS"
			}
			fmt.Fprintf(&b, `<span class="pill">%s</span>`, Escape(label))
		}
	} else {
		proto := t.protos[0]
		fmt.Fprintf(&b, `<span class="pill">%s</span><span class="pill">Отдельная ссылка</span>`, Escape(protocolLabels[proto]))
	}
	b.WriteString("</div></div></div>" + badge + "</div>")
	qr := qrAttr(t.qr, t.name, t.link, t.protos, t.kind, t.port)
	if t.subscription {
		limit := "Без лимита"
		if t.maxDevices > 0 {
			limit = fmt.Sprintf("%d / %d", t.devices, t.maxDevices)
		}
		fmt.Fprintf(&b, `<div class="account-metrics"><div><span>Устройства · HWID</span><b>%s</b></div><div><span>Трафик: %s</span><b>↑ %s · ↓ %s</b></div></div><div class="actions"><button class="btn primary" data-copy="%s">Скопировать подписку</button><button %s>QR</button></div>`, limit, formatSize(t.up+t.down), formatSize(t.up), formatSize(t.down), link, qr)
		fmt.Fprintf(&b, `<details open><summary>Настройки и устройства</summary><label>Ссылка подписки</label><input class="sub-url" value="%s" readonly aria-label="Ссылка подписки %s"><form method="post" action="%s/subscription-action">%s<div class="form-grid"><div><label>Имя пользователя</label><input name="name" value="%s" required maxlength="80"></div><div><label>Лимит HWID · 0 без привязки</label><input type="number" name="max_devices" min="0" max="20" value="%d" required></div></div><div class="checks">`, link, name, r.path, hidden(d.CSRF, "operation", "update", "id", t.id), name, t.maxDevices)
		for _, p := range []string{"vless", "hysteria", "tuic"} {
			checked := ""
			if contains(t.protos, p) {
				checked = "checked"
			}
			fmt.Fprintf(&b, `<label class="check"><input type="checkbox" name="%s" value="1" %s>%s</label>`, p, checked, protocolLabels[p])
		}
		b.WriteString(`</div><button class="primary">Сохранить настройки</button></form><p class="note">Переход между 0 и ненулевым лимитом отзывает прежние ключи. Время обновления подписки не означает присутствие устройства онлайн.</p>`)
		action := func(op, text, device, confirm string) string {
			fields := []string{"operation", op, "id", t.id}
			if device != "" {
				fields = append(fields, "device_id", device)
			}
			class := "quiet"
			if op == "delete" || op == "rotate" || op == "revoke" {
				class = "danger"
			}
			dc := ""
			if confirm != "" {
				dc = ` data-confirm="` + Escape(confirm) + `"`
			}
			return fmt.Sprintf(`<form method="post" action="%s/subscription-action"%s>%s<button class="%s">%s</button></form>`, r.path, dc, hidden(d.CSRF, fields...), class, text)
		}
		devices := rows(t.source["devices"])
		for _, dev := range devices {
			revoked := boolVal(dev["revoked"])
			seen := "—"
			if n := num(dev["last_seen"]); n > 0 {
				seen = time.Unix(int64(n), 0).UTC().Format("02.01 15:04 UTC")
			}
			label, op, button := "Разрешено", "revoke", "Отозвать"
			if revoked {
				label, op, button = "Отозвано", "allow", "Разрешить"
			}
			fmt.Fprintf(&b, `<div class="device"><div><b>%s</b><small>%s · обновление %s</small></div>%s</div>`, Escape(stringValue(dev["name"])), label, seen, action(op, button, stringValue(dev["id"]), ""))
		}
		if len(devices) == 0 {
			b.WriteString(`<p class="muted">Устройства появятся после импорта подписки.</p>`)
		}
		toggle := "Включить"
		if t.enabled {
			toggle = "Отключить"
		}
		b.WriteString(`<div class="actions">` + action("toggle", toggle, "", "") + action("rotate", "Сменить ссылку", "", "Сменить ссылку и отозвать ключи всех устройств?") + action("delete", "Удалить", "", "Удалить подписку и отозвать все её ключи?") + "</div></details>")
	} else {
		proto := t.protos[0]
		awg := strings.HasPrefix(proto, "awg")
		copyLabel := "Скопировать ссылку"
		if awg {
			copyLabel = "Скопировать конфигурацию"
		}
		fmt.Fprintf(&b, `<div class="account-metrics"><div><span>Получено</span><b>%s</b></div><div><span>Отправлено</span><b>%s</b></div><div><span>Всего</span><b>%s</b></div></div><div class="actions"><button class="primary" data-copy="%s">%s</button><button %s>QR</button></div><details open><form method="post" action="%s/client-action" data-client-action>%s<label for="rename-%s">Имя клиента</label><input id="rename-%s" name="name" value="%s" required maxlength="80"><button style="margin:12px 0" class="primary">Сохранить имя</button><p data-form-status role="status"></p></form><summary>Параметры подключения</summary>`, formatSize(t.down), formatSize(t.up), formatSize(t.up+t.down), link, copyLabel, qr, r.path, hidden(d.CSRF, "id", t.id, "kind", t.kind, "operation", "rename"), id, id, name)
		if proto == "mtproto" {
			secrets := stringsOf(t.source["device_secrets"])
			if len(secrets) == 0 {
				secrets = []string{stringValue(t.source["secret"])}
			}
			fmt.Fprintf(&b, `<p class="muted">%d отдельных ключей устройств · Telegram не передаёт серверу HWID</p><div class="mtproto-access-head"><span>TCP-порт</span><b>%d</b><small>Открыт панелью в firewall</small></div><div class="mtproto-devices">`, len(secrets), t.port)
			for i, secret := range secrets {
				deviceLink := ""
				if d.Link != nil {
					copy := map[string]any{}
					for k, v := range t.source {
						copy[k] = v
					}
					copy["secret"] = secret
					copy["name"] = fmt.Sprintf("%s · %d", t.name, i+1)
					deviceLink = d.Link(copy)
				} else if i == 0 {
					deviceLink = t.link
				}
				deviceQR := fmt.Sprintf("%s/__qr?secret=%s&protocol=mtproto&port=%d", r.path, url.QueryEscape(secret), t.port)
				fmt.Fprintf(&b, `<div class="mtproto-device"><div><b>Устройство %d</b><small>Отдельный ключ доступа</small></div><button type="button" data-copy="%s">Скопировать</button><button type="button" %s>QR</button></div>`, i+1, Escape(deviceLink), qrAttr(deviceQR, fmt.Sprintf("%s · устройство %d", t.name, i+1), deviceLink, t.protos, t.kind, t.port))
			}
			b.WriteString("</div>")
		} else {
			b.WriteString(`<p class="muted">Отдельное подключение · без ограничения устройств</p>`)
			if awg {
				fmt.Fprintf(&b, `<textarea class="sub-url" readonly rows="8" aria-label="Конфигурация AWG %s">%s</textarea>`, name, link)
			} else {
				fmt.Fprintf(&b, `<input class="sub-url" value="%s" readonly aria-label="Ссылка %s">`, link, name)
			}
		}
		if rl := d.RealityLinks[t.id]; rl != "" {
			fmt.Fprintf(&b, `<label>Reality-ссылка (маскируется под белый список)</label><div class="secret-editor"><input class="sub-url" value="%s" readonly><button type="button" data-copy="%s">Копировать</button></div><small>Тот же ключ, но TLS-handshake маскируется под белый сайт. Подключение на порт, отличный от 443.</small>`, Escape(rl), Escape(rl))
		}
		b.WriteString(`<div class="account-actions">`)
		if awg {
			fmt.Fprintf(&b, `<a class="btn" href="%s/awg-config?id=%s">Скачать .conf</a>`, r.path, Escape(url.QueryEscape(t.id)))
		}
		fmt.Fprintf(&b, `<form method="post" action="%s/delete-user" data-confirm="Удалить это подключение?">%s<button class="danger">Удалить подключение</button></form></div>`, r.path, hidden(d.CSRF, "id", t.id))
		if proto == "web" || proto == "mtproto" {
			fmt.Fprintf(&b, `<form method="post" action="%s/client-action" data-client-action data-client-confirm="После сохранения прежний секрет сразу перестанет работать. Продолжить?">%s<label for="secret-%s">Секрет %s</label><div class="secret-editor"><input id="secret-%s" name="secret" type="password" value="%s" minlength="32" maxlength="34" pattern="(?:dd)?[0-9A-Fa-f]{32}" autocomplete="off" spellcheck="false" required><button type="button" data-secret-reveal="secret-%s">Показать</button><button class="primary">Сохранить</button></div><small>32 символа 0–9, a–f. Для MTProto можно вставить секрет из Telegram с префиксом dd. Порт подключения не изменяется.</small><p data-form-status role="status"></p></form>`, r.path, hidden(d.CSRF, "id", t.id, "kind", "direct", "operation", "secret"), id, protocolLabels[proto], id, Escape(stringValue(t.source["secret"])), id)
		}
		b.WriteString("</details>")
	}
	b.WriteString("</article>")
	expiry := ""
	if t.expires > 0 {
		expiry = time.Unix(t.expires, 0).Format("2006-01-02")
	}
	checkID := t.id
	checkHide := ""
	if t.subscription {
		checkID = ""
		for _, p := range d.Profiles {
			if stringValue(p["subscription_id"]) == t.id && stringValue(p["protocol"]) == "vless" {
				checkID = stringValue(p["id"])
				break
			}
		}
		if checkID == "" {
			checkHide = "hidden"
		}
	}
	b.WriteString(r.render("client-tail.html", "ZZONYXCSRFzz", token(d.CSRF), "ZZONYXCLIENTIDzz", id, "ZZONYXCLIENTKINDzz", t.kind, "ZZONYXCLIENTLIMITzz", strconv.FormatInt(t.limit, 10), "ZZONYXCLIENTEXPIRYzz", expiry, "ZZONYXCHECKIDzz", Escape(checkID), "ZZONYXCHECKHIDEzz", checkHide))
	b.WriteString("</dialog>")
	return b.String()
}
func (r *Renderer) Users(d UsersData) string {
	items := d.items(r)
	var rowHTML, dialogs, summary, invites, plans strings.Builder
	var total float64
	active, sub := 0, 0
	for _, t := range items {
		total += t.up + t.down
		if t.active {
			active++
		}
		if t.subscription {
			sub++
		}
		rowHTML.WriteString(r.userRow(d, t))
		dialogs.WriteString(r.clientDialog(d, t))
	}
	for _, p := range d.OpenFlux {
		if boolVal(p["active"]) {
			active++
		}
		rowHTML.WriteString(r.fluxRow(p, d.CSRF))
	}
	summary.WriteString(`<div class="clients-summary">`)
	for _, entry := range [][2]string{{"Всего", strconv.Itoa(len(items) + len(d.OpenFlux))}, {"Передают данные", strconv.Itoa(active)}, {"Подписки", strconv.Itoa(sub)}, {"Трафик", formatSize(total)}} {
		fmt.Fprintf(&summary, `<div class="client-stat"><span>%s</span><b>%s</b></div>`, entry[0], entry[1])
	}
	summary.WriteString("</div>")
	for _, iv := range d.Invites {
		id, name := stringValue(iv["id"]), orString(stringValue(iv["name"]), "Гость")
		token := stringValue(iv["token"])
		link := "https://" + d.Domain + "/onyx-invite/" + url.PathEscape(token)
		ps := stringsOf(iv["protocols"])
		if len(ps) == 0 {
			ps = []string{"vless"}
		}
		end := "бессрочно"
		if n := num(iv["expires_at"]); n > 0 {
			end = time.Unix(int64(n), 0).Format("02.01.2006")
		}
		count := strconv.Itoa(int(num(iv["max_uses"])))
		if iv["max_uses"] == nil {
			count = "1"
		} else if count == "0" {
			count = "∞"
		}
		protoNames := []string{}
		for _, p := range ps {
			label := orString(protocolLabels[p], p)
			if p == "vless" {
				label = "VLESS"
			}
			protoNames = append(protoNames, label)
		}
		class, title := "", "Отключено"
		if enabled(iv) {
			class, title = " on", "Активно"
		}
		fmt.Fprintf(&invites, `<div class="invite-card"><div><b>%s</b><small>%d / %s активаций · до %s · %s</small></div><div class="actions"><button type="button" class="icon-btn" %s aria-label="QR приглашения" title="QR">%s</button><button type="button" class="icon-btn" data-copy="%s" aria-label="Скопировать приглашение" title="Копировать">%s</button><form method="post" action="%s/invite-action" data-confirm="Удалить приглашение?">%s<button class="icon-btn danger" aria-label="Удалить приглашение" title="Удалить">%s</button></form></div><span class="badge%s" title="%s"></span></div>`, Escape(name), int(num(iv["uses"])), count, end, Escape(strings.Join(protoNames, " + ")), qrAttr(r.path+"/invite-qr?id="+url.QueryEscape(id), name, link, ps, "subscription", 0), r.Icon("qr"), Escape(link), r.Icon("copy"), r.path, hidden(d.CSRF, "operation", "delete", "id", id), r.Icon("trash"), class, title)
	}
	if invites.Len() == 0 {
		invites.WriteString(`<p class="empty">Приглашений пока нет. Создайте ссылку — гость получит подписку сам, без ручного копирования ключей.</p>`)
	}
	if boolVal(d.Trial["enabled"]) {
		days := val(d.Trial, "days", "3")
		fmt.Fprintf(&plans, `<option value="trial" data-days="%s" data-devices="%s" data-limit="0" data-vless="1" data-hysteria="0" data-tuic="0">✦ Триал — %s дн.</option>`, Escape(days), Escape(val(d.Trial, "max_devices", "1")), Escape(days))
	}
	for _, p := range d.Plans {
		if !enabled(p) {
			continue
		}
		ps := stringsOf(p["protocols"])
		if len(ps) == 0 {
			ps = []string{"vless"}
		}
		days := int(num(p["days"]))
		if days <= 0 {
			days = 30
		}
		fmt.Fprintf(&plans, `<option value="%s" data-days="%d" data-devices="%d" data-limit="%d" data-vless="%d" data-hysteria="%d" data-tuic="%d">%s — %d дн.</option>`, Escape(stringValue(p["id"])), days, int(num(p["max_devices"])), int(num(p["limit_gb"])), intBool(contains(ps, "vless")), intBool(contains(ps, "hysteria")), intBool(contains(ps, "tuic")), Escape(orString(stringValue(p["name"]), "Тариф")), days)
	}
	result := r.render("users.html", "ZZONYXCSRFzz", token(d.CSRF), "ZZONYXDOMAINzz", Escape(d.Domain), "ZZONYXCLIENTCOUNTzz", strconv.Itoa(len(items)), "ZZONYXCLIENTSUMMARYzz", summary.String(), "ZZONYXCLIENTROWSzz", rowHTML.String(), "ZZONYXCLIENTDIALOGSzz", dialogs.String(), "ZZONYXINVITESzz", invites.String(), "ZZONYXPLANSzz", plans.String())
	if len(d.OpenFlux) > 0 {
		// The original script assumes false means a verified stopped process.
		// Unknown evidence must not turn into a false stopped state after polling.
		result = strings.ReplaceAll(result, "flux?(c.active?'Работает':'Остановлен')", "flux?(c.active?'Работает':c.activity_known===false?'Нет данных':'Остановлен')")
	}
	return result
}
func (r *Renderer) fluxRow(p map[string]any, csrf string) string {
	id := stringValue(p["id"])
	name := orString(stringValue(p["name"]), "OpenFlux")
	link := stringValue(p["url"])
	on, active := enabled(p), boolVal(p["active"])
	platform := choose(stringValue(p["platform"]) == "ios", "iOS", "Android")
	provider := choose(stringValue(p["transport"]) == "mailru", "Mail.ru", "Яндекс")
	badge := stateBadge(active, on)
	if on {
		if known, exists := p["activity_known"].(bool); exists && !known {
			badge = `<span class="badge">Нет данных</span>`
		} else if active {
			badge = `<span class="badge on">Работает</span>`
		} else {
			badge = `<span class="badge">Остановлен</span>`
		}
	}
	state := fmt.Sprintf(`<form method="post" action="%s/openflux-profile">%s<button class="access-switch" type="submit" role="switch" aria-label="Доступ OpenFlux — %s" aria-checked="%t" title="%s OpenFlux"></button></form>`, r.path, hidden(csrf, "operation", choose(on, "disable", "enable"), "id", id), Escape(name), on, choose(on, "Остановить", "Запустить"))
	action := fmt.Sprintf(`<button class="icon-btn" %s aria-label="QR ссылки — %s" title="QR ссылки на документ">%s</button><button class="icon-btn" data-copy="%s" aria-label="Скопировать ссылку — %s" title="Копировать ссылку на документ">%s</button><form method="post" action="%s/openflux-profile" data-confirm="Удалить профиль OpenFlux «%s» и остановить его службу?">%s<button class="icon-btn danger" aria-label="Удалить — %s" title="Удалить">%s</button></form>`, qrAttr(r.path+"/openflux-qr?id="+url.QueryEscape(id), name, link, []string{"openflux"}, "direct", 0), Escape(name), r.Icon("qr"), Escape(link), Escape(name), r.Icon("copy"), r.path, Escape(name), hidden(csrf, "operation", "delete", "id", id), Escape(name), r.Icon("trash"))
	return fmt.Sprintf(`<tr data-client data-id="openflux-%s" data-kind="openflux" data-protocols="openflux" data-name="%s" data-enabled="%d" data-active="%d" data-created="%d" data-traffic="0" data-link="%s"><td class="select-col"><input type="checkbox" data-select-client aria-label="OpenFlux управляется отдельно" disabled></td><td class="client-name" data-label="Клиент"><div class="client-identity"><span class="client-initial mini-avatar" aria-hidden="true" style="background:#4a5568">OF</span><div><strong>%s</strong><small>Отдельное подключение · %s</small>%s</div></div></td><td class="state-col" data-label="Доступ">%s</td><td class="activity-col" data-label="Активность">%s</td><td class="protocol-col" data-label="Протоколы">%s</td><td class="traffic-cell" data-label="Трафик"><b>—</b><small>Счётчики OpenFlux недоступны</small></td><td class="hwid-cell" data-label="Устройства">%s<small>%s Docs</small></td><td class="actions-col" data-label="Действия"><div class="row-actions">%s</div></td></tr>`, Escape(id), Escape(name), intBool(on), intBool(active), int64(num(p["created_at"])), Escape(link), Escape(name), platform, badge, state, badge, clientProtocols([]string{"openflux"}), platform, provider, action)
}
func limitBar(used, gb int64) string {
	if gb <= 0 {
		return ""
	}
	share := math.Min(100, math.Max(0, 100*float64(used)/(float64(gb)*1073741824)))
	class := ""
	if share >= 100 {
		class = " limit-bar-over"
	} else if share >= 80 {
		class = " limit-bar-warn"
	}
	return fmt.Sprintf(`<div class="limit-bar%s" title="Месячный лимит: %s из %d ГБ"><i style="width:%.1f%%"></i></div><small class="limit-note">%s из %d ГБ в этом месяце</small>`, class, formatSize(used), gb, share, formatSize(used), gb)
}
func spark(v []int64) string {
	if len(v) < 2 {
		return ""
	}
	peak := int64(1)
	for _, n := range v {
		peak = max(peak, n)
	}
	points := []string{}
	step := 96.0 / float64(len(v)-1)
	for i, n := range v {
		points = append(points, fmt.Sprintf("%.1f,%.1f", float64(i)*step, 24-21*float64(max(0, n))/float64(peak)))
	}
	line := strings.Join(points, " ")
	return fmt.Sprintf(`<svg class="spark" viewBox="0 0 96 26" width="96" height="26" role="img" aria-label="Потребление за сутки"><polygon points="0,26 %s 96,26" fill="var(--tint)" stroke="none"/><polyline points="%s" fill="none" stroke="var(--accent)" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>`, line, line)
}
