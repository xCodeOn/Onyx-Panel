package ui

import (
	"encoding/base64"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

type PublicQR struct{ Label, Hint, Link, PNG string }

func validPNG(s string) bool {
	if len(s) > 4<<20 {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) > 8 && string(b[:8]) == "\x89PNG\r\n\x1a\n"
}
func (r *Renderer) Subscription(sub map[string]any, used, limitGB, expiry int64, qrs []PublicQR) string {
	name := Escape(val(sub, "name", "Ваш доступ"))
	eye := "Личный доступ"
	if expiry > 0 {
		eye = "активна до " + time.Unix(expiry, 0).Format("02.01.2006")
	}
	limit := ""
	bar := `<div class="bar"><i style="width:100%%;opacity:.18"></i></div>`
	if limitGB > 0 {
		limit = fmt.Sprintf(` <span class="muted">из %d ГБ</span>`, limitGB)
		share := math.Min(100.0, math.Max(0, 100*float64(used)/(float64(limitGB)*1073741824)))
		class := "bar"
		if share >= 100 {
			class += " over"
		} else if share >= 80 {
			class += " warn"
		}
		bar = fmt.Sprintf(`<div class="%s"><i style="width:%.1f%%"></i></div>`, class, share)
	}
	var rows strings.Builder
	for _, q := range qrs {
		if !validPNG(q.PNG) {
			continue
		}
		fmt.Fprintf(&rows, `<div class="qr-card"><span class="qr-box"><img alt="QR: %s" src="data:image/png;base64,%s"></span><h3>%s</h3><p>%s</p><button type="button" class="btn" style="padding:8px 15px;font-size:12.5px" data-copy="%s">Скопировать ключ</button></div>`, Escape(q.Label), q.PNG, Escape(q.Label), Escape(q.Hint), Escape(q.Link))
	}
	return r.render("public-subscription.html", "ZZONYXNAMEzz", name, "ZZONYXEYEBROWzz", eye, "ZZONYXUSEDzz", formatSize(used), "ZZONYXLIMITzz", limit, "ZZONYXBARzz", bar, "ZZONYXQRSzz", rows.String())
}
func (r *Renderer) Invite(invite, claimed map[string]any, domain, invitePath, png string) string {
	if claimed != nil {
		qr := ""
		if validPNG(png) {
			qr = `<img src="data:image/png;base64,` + png + `" alt="QR-код подписки" style="display:block;width:220px;height:220px;margin:16px auto 4px;background:#fff;padding:12px;border-radius:14px">`
		}
		return r.render("public-invite-claimed.html", "ZZONYXNAMEzz", Escape(val(claimed, "name", "Гость")), "ZZONYXTOKENzz", Escape(stringValue(claimed["token"])), "ZZONYXDOMAINzz", Escape(domain), "ZZONYXQRzz", qr)
	}
	if invite == nil {
		return r.Public("Приглашение", `<div class="wrap"><div class="card dead"><b>Приглашение не найдено</b><p>Ссылка недействительна: проверьте адрес или попросите новую у администратора.</p></div></div>`)
	}
	maxUses := int(num(invite["max_uses"]))
	if invite["max_uses"] == nil {
		maxUses = 1
	}
	left := maxUses - int(num(invite["uses"]))
	expires := int64(num(invite["expires_at"]))
	problem := ""
	if !enabled(invite) {
		problem = "Приглашение отключено администратором."
	} else if expires > 0 && time.Now().Unix() > expires {
		problem = "Срок действия приглашения истёк."
	} else if maxUses > 0 && left <= 0 {
		problem = "Лимит активаций исчерпан."
	}
	if problem != "" {
		return r.Public("Приглашение", `<div class="wrap"><div class="card dead"><b>Приглашение недоступно</b><p>`+problem+"</p></div></div>")
	}
	ps := append([]string(nil), stringsOf(invite["protocols"])...)
	for i, p := range ps {
		if p == "vless" || p == "hysteria" {
			ps[i] = protocolLabels[p]
		}
	}
	until, leftNote := "", ""
	if expires > 0 {
		until = " · до " + time.Unix(expires, 0).Format("02.01.2006")
	}
	if maxUses > 1 {
		leftNote = " Осталось активаций: " + strconv.Itoa(left) + "."
	}
	return r.render("public-invite.html", "ZZONYXNAMEzz", Escape(val(invite, "name", "Гость")), "ZZONYXPROTOzz", Escape(strings.Join(ps, " + ")), "ZZONYXUNTILzz", until, "ZZONYXLEFTzz", leftNote, "/ZZONYXINVITEPATHzz", Escape(invitePath))
}
