package ui

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

type SettingsData struct {
	CSRF, Domain             string
	State                    map[string]any
	Extra                    map[string]any
	Presets, APIKeys, Logins []map[string]any
	UnboundOn, AdblockOn     bool
	HasDraft                 bool
	RestoreStatusAvailable   bool
}

func val(m map[string]any, k string, d string) string {
	if m[k] == nil {
		return d
	}
	return stringValue(m[k])
}
func checked(v bool) string {
	if v {
		return "checked"
	}
	return ""
}
func selected(v bool) string {
	if v {
		return "selected"
	}
	return ""
}
func flagClass(v bool) string {
	if v {
		return "on"
	}
	return ""
}
func choose(v bool, a, b string) string {
	if v {
		return a
	}
	return b
}
func (r *Renderer) setRender(name string, values ...string) string {
	p := make([]string, 0, len(values)*2)
	for i, v := range values {
		p = append(p, fmt.Sprintf("ZZONYXSET%03dzz", i), v)
	}
	return r.render("settings-"+name+".html", p...)
}
func (r *Renderer) Settings(d SettingsData) string {
	p, c := r.path, token(d.CSRF)
	expand := r.templates["settings-expand.html"]
	cfg := d.State
	admin := obj(cfg["admin"])
	tg := obj(cfg["telegram"])
	events := obj(tg["events"])
	quiet := obj(tg["quiet"])
	backups := obj(cfg["backups"])
	last := obj(backups["last"])
	totp := obj(cfg["totp"])
	observer := obj(cfg["observer"])
	trial := obj(cfg["trial"])
	bypass := obj(cfg["bypass"])
	adblock := obj(cfg["adblock"])
	censor := obj(cfg["censor"])
	panelURL := p
	if d.Domain != "" {
		panelURL = "https://" + d.Domain + p
	}
	panelURL = Escape(panelURL)
	var eventChecks, hours strings.Builder
	for _, e := range [][2]string{{"expiry", "Истечение доступов"}, {"logins", "Входы в панель"}, {"cascades", "Каскады"}, {"backups", "Автобэкапы"}, {"openflux", "OpenFlux: документы"}, {"alerts", "Состояние сервера"}, {"limits", "Лимиты трафика"}} {
		fmt.Fprintf(&eventChecks, `<label class="choice-card"><input type="checkbox" name="event_%s" value="1" %s><span><strong>%s</strong></span></label>`, e[0], checked(events[e[0]] == nil || boolVal(events[e[0]])), e[1])
	}
	for h := 0; h < 24; h++ {
		fmt.Fprintf(&hours, `<option value="%d" %s>%02d:00</option>`, h, selected(strconv.Itoa(h) == val(backups, "hour", "4")), h)
	}
	backupStatus := "Копий пока не было."
	if t := num(last["ts"]); t > 0 {
		backupStatus = fmt.Sprintf("Последний: %s — %s.", time.Unix(int64(t), 0).Format("02.01.2006 15:04"), stringValue(last["message"]))
	}
	tgOn := stringValue(tg["token"]) != "" && stringValue(tg["chat"]) != ""
	tgCard := r.setRender("tg_card", flagClass(tgOn), choose(tgOn, "подключено", "не настроено"), expand, p, c, Escape(stringValue(tg["token"])), Escape(stringValue(tg["chat"])), eventChecks.String(), checked(boolVal(quiet["enabled"])), Escape(val(quiet, "from", "23")), Escape(val(quiet, "to", "7")), Escape(backupStatus), p, c, selected(val(backups, "mode", "off") == "off"), selected(val(backups, "mode", "") == "telegram"), hours.String(), Escape(val(backups, "keep", "7")))
	var planRows, promoRows strings.Builder
	for _, plan := range rows(cfg["plans"]) {
		ps := stringsOf(plan["protocols"])
		names := []string{}
		for _, p := range ps {
			label := orString(protocolLabels[p], p)
			if p == "vless" {
				label = "VLESS"
			}
			names = append(names, label)
		}
		lim := ""
		if n := num(plan["limit_gb"]); n > 0 {
			lim = fmt.Sprintf(" · %d ГБ/мес", int(n))
		}
		fmt.Fprintf(&planRows, `<div class="api-key-row"><b>%s</b><span class="muted">%s дн. · %s устр. · %s%s</span><form method="post" action="%s/plans-save" data-confirm="Удалить тариф?">%s<button class="danger">Удалить</button></form></div>`, Escape(stringValue(plan["name"])), Escape(val(plan, "days", "30")), Escape(val(plan, "max_devices", "0")), Escape(strings.Join(names, " + ")), lim, p, hidden(c, "operation", "delete", "id", stringValue(plan["id"])))
	}
	if planRows.Len() == 0 {
		planRows.WriteString(`<p class="muted" style="font-size:12px;margin:6px 0">Тарифов пока нет.</p>`)
	}
	codes := obj(obj(cfg["promo"])["codes"])
	keys := make([]string, 0, len(codes))
	for k := range codes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := obj(codes[k])
		limit := "без лимита"
		if n := num(v["max_uses"]); n > 0 {
			limit = fmt.Sprintf("%d/%d", int(num(v["used"])), int(n))
		}
		fmt.Fprintf(&promoRows, `<div class="api-key-row"><b>%s</b><span class="muted">+%d дн. · %s</span><form method="post" action="%s/promo-delete">%s<button class="danger">Удалить</button></form></div>`, Escape(k), int(num(v["bonus_days"])), limit, p, hidden(c, "code", k))
	}
	if promoRows.Len() == 0 {
		promoRows.WriteString(`<p class="muted" style="font-size:12px;margin:6px 0">Промокодов пока нет.</p>`)
	}
	plansCard := r.setRender("plans_card", expand, planRows.String(), p, c, p, c, checked(boolVal(trial["enabled"])), Escape(val(trial, "days", "3")), Escape(val(trial, "max_devices", "1")), promoRows.String(), p, c)
	var censorRows strings.Builder
	for _, target := range rows(censor["targets"]) {
		state := "—"
		switch stringValue(target["status"]) {
		case "up":
			state = "🟢 доступен"
		case "blocked":
			state = "⛔ заблокирован"
		}
		fmt.Fprintf(&censorRows, `<tr><td>%s</td><td>%s</td><td>%s</td></tr>`, Escape(orString(stringValue(target["label"]), stringValue(target["host"]))), Escape(stringValue(target["port"])), state)
	}
	if censorRows.Len() == 0 {
		censorRows.WriteString(`<tr><td colspan="3" class="muted">Проверка запускается каждые 6 часов автоматически</td></tr>`)
	}
	var ports []string
	switch a := bypass["hopping_ports"].(type) {
	case []any:
		for _, x := range a {
			ports = append(ports, stringValue(x))
		}
	case []int:
		for _, x := range a {
			ports = append(ports, strconv.Itoa(x))
		}
	}
	fragment := val(bypass, "fragment", "off")
	bypassCard := r.setRender("bypass_card", expand, p, c, selected(fragment == "off"), selected(fragment == "light"), selected(fragment == "strong"), Escape(strings.Join(stringsOf(bypass["fp_pool"]), ",")), Escape(strings.Join(ports, ",")), checked(boolVal(bypass["fp_rotation"])), checked(boolVal(bypass["least_ping"])), checked(boolVal(bypass["ipv6"])), checked(boolVal(bypass["honeypot"])), checked(d.UnboundOn), censorRows.String())
	adStatus := "Антиреклама выключена"
	adButton, adForm := "", ""
	if d.AdblockOn {
		adStatus = "Антиреклама включена · список ещё не обновлялся"
		if ts := num(adblock["updated_ts"]); ts > 0 {
			adStatus = fmt.Sprintf("Антиреклама включена · доменов в списке: %d · обновлено %s", int(num(adblock["domains"])), time.Unix(int64(ts), 0).Format("02.01.2006 15:04"))
		}
		adButton = `<button type="submit" form="adblockUpdate" class="btn">Обновить список сейчас</button>`
		adForm = fmt.Sprintf(`<form id="adblockUpdate" action="%s/adblock-update" hidden>%s</form>`, p, hidden(c))
	}
	if e := stringValue(adblock["error"]); e != "" {
		adStatus += " · ошибка обновления: " + e
	}
	adCard := r.setRender("adblock_card", flagClass(d.AdblockOn), choose(d.AdblockOn, "включена", "выключена"), expand, choose(d.AdblockOn, "ok", ""), Escape(adStatus), p, c, checked(d.AdblockOn), Escape(strings.Join(stringsOf(adblock["deny"]), "\n")), Escape(strings.Join(stringsOf(adblock["allow"]), "\n")), adButton, adForm)
	var apiRows, loginRows strings.Builder
	for _, k := range d.APIKeys {
		used := "не использовался"
		if ts := num(k["last_used"]); ts > 0 {
			used = "использован " + time.Unix(int64(ts), 0).Format("02.01.2006")
		}
		fmt.Fprintf(&apiRows, `<div class="api-key-row"><b>%s</b><span class="muted">создан %s</span><span class="muted">%s</span><form method="post" action="%s/api-keys-delete">%s<button class="danger">Отозвать</button></form></div>`, Escape(stringValue(k["name"])), time.Unix(int64(num(k["created"])), 0).Format("02.01.2006"), used, p, hidden(c, "id", stringValue(k["id"])))
	}
	if apiRows.Len() == 0 {
		apiRows.WriteString(`<p class="muted" style="font-size:12px;margin:6px 0">Ключей пока нет.</p>`)
	}
	for _, l := range d.Logins {
		ok := l["ok"] == nil || boolVal(l["ok"])
		class, fail, newdev := "", "", ""
		if !ok {
			class = " class=login-failed"
			fail = " · <b>неудачная попытка</b>"
		}
		if boolVal(l["new_device"]) {
			newdev = " · новое устройство"
		}
		dev := []rune(stringValue(l["device"]))
		if len(dev) > 60 {
			dev = dev[:60]
		}
		fmt.Fprintf(&loginRows, `<tr%s><td>%s</td><td>%s <span class="muted">(%s)</span></td><td>%s</td><td class="muted">%s%s%s</td></tr>`, class, time.Unix(int64(num(l["ts"])), 0).Format("02.01 15:04"), Escape(stringValue(l["user"])), Escape(val(l, "role", "admin")), Escape(stringValue(l["ip"])), Escape(string(dev)), newdev, fail)
	}
	if loginRows.Len() == 0 {
		loginRows.WriteString(`<tr><td colspan="4" class="muted">Пока нет записей</td></tr>`)
	}
	totpOn := boolVal(totp["enabled"])
	totpStatus := choose(totpOn, "включена", "выключена")
	disable := ""
	if totpOn {
		disable = `<button type="button" class="btn danger" id="totpDisableBtn">Выключить 2FA</button>`
	}
	secCard := r.setRender("security_card", flagClass(totpOn), totpStatus, expand, totpStatus, choose(totpOn, "Настроить заново", "Включить 2FA"), disable, p, c, Escape(stringValue(observer["user"])), choose(stringValue(observer["hash"]) != "", "Оставить текущий", "Минимум 3 символа"), panelURL, apiRows.String(), p, c, loginRows.String())
	observe, portsCard, cloud := r.extraSettings(d)
	editor := r.editor(d.Presets, c)
	if d.HasDraft {
		editor = strings.Replace(editor, "Создать заглушку</button></div></div>", "Создать заглушку</button><span class=\"pill\">Черновик не опубликован</span></div></div>", 1)
	}
	editorCard, editorRest, found := strings.Cut(editor, "\n<dialog ")
	if found {
		editorRest = "\n<dialog " + editorRest
	}
	securityJS := strings.NewReplacer("@@PATH@@", strconv.Quote(p), "@@CSRF@@", strconv.Quote(c)).Replace(r.templates["settings-security_js.html"])
	panelJS := r.templates["settings-panel_js.html"]
	if d.RestoreStatusAvailable {
		const anchor = `pick.addEventListener("click",()=>file.click());`
		const poll = `let restoreTimer=null,restoreKnown=false,restoreAttempts=0;
async function pollRestore(force=false){
 if(force){restoreKnown=true;restoreAttempts=0}
 clearTimeout(restoreTimer);
 if((file.files&&file.files.length)||preview.open){if(restoreKnown)restoreTimer=setTimeout(()=>pollRestore(),3000);return}
 try{
 const rr=await fetch(importForm.getAttribute("action")+"-status",{cache:"no-store",headers:{"X-Onyx-Async":"1"}});
 if(rr.status===404){pick.disabled=false;return}
 if(rr.status===401||rr.status===403||rr.redirected){if(restoreKnown){status.className="panel-setting-status";status.textContent="Войдите снова и проверьте статус восстановления."}return}
 if(!rr.ok)throw new Error("maintenance");
 const job=await rr.json();if(!job.ok)return;
 const busy=["pending","running","committed","rolledback"].includes(job.phase);
 restoreKnown=busy;pick.disabled=busy;
 status.className="panel-setting-status"+(job.phase==="done"?" ok":job.phase==="failed"?" err":"");status.textContent=job.message||"Состояние восстановления неизвестно.";
 if(busy&&restoreAttempts++<240)restoreTimer=setTimeout(()=>pollRestore(),3000);
 }catch(e){if(restoreKnown){pick.disabled=true;status.className="panel-setting-status";status.textContent="Панель временно недоступна. Восстановление ещё не подтверждено.";if(restoreAttempts++<240)restoreTimer=setTimeout(()=>pollRestore(),3000)}}
}
pollRestore();
`
		panelJS = strings.Replace(panelJS, anchor, poll+anchor, 1)
		panelJS = strings.Replace(panelJS, "submit(importForm,status)});", `submit(importForm,status,res=>{if(res.phase==="pending"){status.className="panel-setting-status";pollRestore(true)}})});`, 1)
	}
	return r.setRender("body", Escape(r.version), r.templates["settings-extra-style.html"], expand, p, panelURL, c, p, p, p, p, c, Escape(val(admin, "user", "admin")), tgCard, plansCard, observe, portsCard, bypassCard, adCard, expand, p, p, c, p, secCard, cloud, editorCard, editorRest, r.render("settings-extra-script.html", "ZZONYXCSRFzz", c), r.templates["settings-security_dialogs.html"], panelJS, securityJS)
}
func (r *Renderer) extraSettings(d SettingsData) (observe, ports, cloud string) {
	x := d.Extra
	a := obj(x["alerts"])
	if a == nil {
		a = obj(d.State["alerts"])
	}
	c := token(d.CSRF)
	labels := map[string]string{"login": "вход", "login-failed": "ошибка входа", "client-create": "создание клиента", "client-delete": "удаление клиента", "client-toggle": "доступ", "client-limit": "лимит", "client-check": "проверка", "subscription-update": "подписка", "subscription-rotate": "ссылка подписки", "cascade-add": "новый каскад", "cascade-delete": "удаление каскада", "node-add": "нода подключена", "node-delete": "нода удалена", "panel-path": "адрес панели", "panel-login": "логин", "panel-password": "пароль", "import": "восстановление", "export": "экспорт копии", "backup-run": "бэкап", "firewall-port": "порт firewall", "invite-create": "приглашение", "invite-claim": "активация приглашения", "security-save": "обход ТСПУ", "security-preset": "пресет обхода", "promo-create": "промокод создан", "promo-delete": "промокод удалён", "unbound-toggle": "DoT-резолвер"}
	var audit, auditExtraOptions, fw, socks strings.Builder
	unknownActions := map[string]bool{}
	for _, item := range rows(x["audit"]) {
		action := stringValue(item["action"])
		if action != "" && labels[action] == "" {
			unknownActions[action] = true
		}
		detail := ""
		if item["details"] != nil && stringValue(item["details"]) != "" {
			detail = `<br><span class="muted">` + Escape(stringValue(item["details"])) + "</span>"
		}
		fmt.Fprintf(&audit, `<tr data-audit-action="%s"><td class="audit-action">%s</td><td>%s</td><td class="audit-target">%s%s</td></tr>`, Escape(action), time.Unix(int64(num(item["ts"])), 0).Format("02.01 15:04"), Escape(orString(labels[action], action)), Escape(orString(stringValue(item["target"]), "—")), detail)
	}
	unknown := make([]string, 0, len(unknownActions))
	for action := range unknownActions {
		unknown = append(unknown, action)
	}
	sort.Strings(unknown)
	for _, action := range unknown {
		fmt.Fprintf(&auditExtraOptions, `<option value="%s">%s</option>`, Escape(action), Escape(action))
	}
	if audit.Len() == 0 {
		audit.WriteString(`<tr><td colspan="3" class="muted">Действий пока не было</td></tr>`)
	}
	observe = r.render("settings-extra-observe.html", "ZZONYXCSRFzz", c, "ZZONYXCPUzz", Escape(val(a, "cpu", "90")), "ZZONYXRAMzz", Escape(val(a, "ram", "90")), "ZZONYXDISKzz", Escape(val(a, "disk", "85")), "ZZONYXLOADzz", Escape(val(a, "load", "4")), "ZZONYXALERTCHECKzz", checked(boolVal(a["enabled"])), "ZZONYXAUDITROWSzz", audit.String(), "ZZONYXAUDITEXTRAOPTIONSzz", auditExtraOptions.String())
	set := map[string]bool{}
	for _, p := range append(stringsOf(x["fw_owned"]), stringsOf(x["fw_extra"])...) {
		set[p] = true
	}
	keys := []string{}
	for p := range set {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	for _, p := range keys {
		port, proto, ok := strings.Cut(p, "/")
		if !ok {
			continue
		}
		fmt.Fprintf(&fw, `<tr><td class="fw-port">%s</td><td>%s</td><td class="muted">открыт панелью</td></tr>`, Escape(port), Escape(strings.ToUpper(proto)))
	}
	if fw.Len() == 0 {
		fw.WriteString(`<tr><td colspan="3" class="muted">Панель ещё не открывала порты в UFW</td></tr>`)
	}
	sockets := rows(x["fw_sockets"])
	for _, s := range sockets[:min(14, len(sockets))] {
		fmt.Fprintf(&socks, `<tr><td class="fw-port">%s</td><td>%s</td><td class="muted">%s</td></tr>`, Escape(stringValue(s["port"])), Escape(strings.ToUpper(stringValue(s["proto"]))), Escape(stringValue(s["process"])))
	}
	if socks.Len() == 0 {
		socks.WriteString(`<tr><td colspan="3" class="muted">Не удалось прочитать слушающие порты</td></tr>`)
	}
	fwOn := boolVal(x["fw_enabled"])
	fwLabel := choose(fwOn, "UFW активен", "UFW не активен")
	if known, ok := x["fw_known"].(bool); ok {
		if !known {
			fwLabel = "UFW: состояние неизвестно"
		} else {
			fwLabel = choose(fwOn, "UFW включён в конфигурации", "UFW выключен в конфигурации")
		}
	}
	ports = r.render("settings-extra-ports.html", "ZZONYXCSRFzz", c, "ZZONYXFWCLASSzz", flagClass(fwOn), "ZZONYXFWSTATEzz", fwLabel, "ZZONYXSOCKETROWSzz", socks.String(), "ZZONYXFWROWSzz", fw.String())
	status, cfg := obj(x["cloud"]), obj(x["cloud_cfg"])
	replacements := []string{"ZZONYXCSRFzz", c}
	for _, key := range []string{"yandex", "mailru", "gdrive"} {
		st, cc := obj(status[key]), obj(cfg[key])
		on := boolVal(st["connected"])
		name := "settings-cloud-" + key + choose(on, "-on.html", "-off.html")
		redirect := stringValue(x["gdrive_redirect"])
		if redirect == "" {
			redirect = "https://" + d.Domain + r.path + "/gdrive-callback"
		}
		frag := r.render(name, "ZZONYXCSRFzz", c, "ZZONYXGDRIVEzz", Escape(redirect))
		// checkbox is independent of authentication status, and prior cloud result remains visible.
		if on && !boolVal(cc["enabled"]) {
			frag = strings.Replace(frag, `value="1" checked`, `value="1" `, 1)
		} else if !on && boolVal(cc["enabled"]) {
			frag = strings.Replace(frag, `value="1" >`, `value="1" checked>`, 1)
		}
		stateClass := "cloud-state"
		label := "Не подключено"
		if on {
			stateClass += " on"
			label = "Подключено"
			if boolVal(st["configured_only"]) {
				stateClass = "cloud-state"
				label = orString(stringValue(st["detail"]), "Настроено · связь не проверена")
			}
		} else if m := stringValue(st["detail"]); m != "" {
			stateClass += " err"
			label = m
		}
		last := obj(cc["last"])
		note := ""
		if n := num(last["ts"]); n > 0 {
			note = " · " + time.Unix(int64(n), 0).Format("02.01 15:04") + " — " + val(last, "message", "ок")
		}
		old := `<span class="cloud-state">Не подключено</span>`
		if on {
			old = `<span class="cloud-state on">Подключено</span>`
		}
		frag = strings.Replace(frag, old, `<span class="`+stateClass+`">`+Escape(label+note)+"</span>", 1)
		replacements = append(replacements, "ZZONYXCLOUD"+key+"zz", frag)
	}
	cloud = r.render("settings-extra-cloud.html", replacements...)
	return
}
func (r *Renderer) editor(presets []map[string]any, c string) string {
	var cards strings.Builder
	data := map[string]map[string]any{}
	order := append([]map[string]any(nil), presets...)
	sort.SliceStable(order, func(i, j int) bool {
		return stringValue(order[i]["id"]) == "standard" && stringValue(order[j]["id"]) != "standard"
	})
	for _, preset := range order {
		id, name, desc := stringValue(preset["id"]), stringValue(preset["name"]), stringValue(preset["description"])
		if id == "" {
			continue
		}
		standard := id == "standard"
		editable := boolVal(preset["custom"]) || strings.HasPrefix(id, "custom-")
		if standard {
			editable = false
		}
		class, pin, edit := "preset", "", ""
		if standard {
			class = "preset pinned"
			pin = `<span class="preset-pin" title="Всегда доступна — изменить или удалить её нельзя">Стандартная</span>`
		}
		if editable {
			edit = fmt.Sprintf(`<button type="button" class="preset-edit-btn" data-edit-preset="%s">Редактировать</button><form class="preset-delete" method="post" action="%s/custom-preset" data-confirm="Удалить свою заглушку «%s»?">%s<button class="danger">Удалить</button></form>`, Escape(id), r.path, Escape(name), hidden(c, "operation", "delete", "preset", id))
		}
		art := orString(map[string]string{"standard": "◆", "countdown": "◷", "cars": "🏎", "cats-repair": "🐱", "loading": "↻"}[id], "✦")
		fmt.Fprintf(&cards, `<div class="%s" data-preset-card data-preset-id="%s" data-preset-standard="%d"><div class="preset-thumb"><div class="preset-art">%s</div><iframe class="preset-frame" aria-hidden="true" tabindex="-1" sandbox="" referrerpolicy="no-referrer" title=" "></iframe></div><div class="preset-veil"><b>%s%s</b><p>%s</p><div class="actions"><button type="button" data-preview-preset="%s">Предпросмотр</button><form method="post" action="%s/apply-preset" data-confirm="Заменить рабочую заглушку «%s»?">%s<button class="primary">Применить</button></form>%s</div></div></div>`, class, Escape(id), intBool(standard), art, Escape(name), pin, Escape(desc), Escape(id), r.path, Escape(name), hidden(c, "preset", id), edit)
		data[id] = map[string]any{"name": name, "description": desc, "html": stringValue(preset["html"]), "custom": editable}
	}
	js, _ := json.Marshal(data)
	template := r.render("settings-editor.html", "ZZONYXCSRFzz", c)
	template = strings.ReplaceAll(template, "const presets={}", "const presets="+string(js))
	template = strings.Replace(template, `<div class="preset-grid"></div>`, `<div class="preset-grid">`+cards.String()+"</div>", 1)
	return template
}
