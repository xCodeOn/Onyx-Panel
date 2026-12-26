package backup

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const CloudConfigPath = "/var/lib/onyx-panel/cloud-backup.json"
const folder = "/OnyxPanel-Backup"
const googleAPI = "https://www.googleapis.com/drive/v3"
const yandexAPI = "https://cloud-api.yandex.net/v1/disk"

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}
type Cloud struct {
	Path string
	HTTP HTTPDoer
	Now  func() time.Time
}
type CloudStatus struct {
	Connected bool   `json:"connected"`
	Email     string `json:"email,omitempty"`
	Detail    string `json:"detail"`
}

func NewCloud(path string) *Cloud {
	return &Cloud{Path: path, HTTP: cloudHTTPClient(nil), Now: time.Now}
}

// All credentials and archives are sent only to known providers. Re-resolve
// and validate every DNS answer before dialing a specific checked public IP;
// do not honor environment proxies or follow redirects.
func cloudHostAllowed(h string) bool {
	h = strings.ToLower(h)
	return h == "www.googleapis.com" || h == "oauth2.googleapis.com" || h == "yandex.net" || strings.HasSuffix(h, ".yandex.net") || h == "mail.ru" || strings.HasSuffix(h, ".mail.ru")
}
func cloudHTTPClient(resolve nodes.Resolver) *http.Client {
	resolver := nodes.NewClient(nil, resolve)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 10 * time.Second, MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, p, e := net.SplitHostPort(addr)
		if e != nil || p != "443" || !cloudHostAllowed(h) {
			return nil, errors.New("cloud destination rejected")
		}
		ips, e := resolver.ResolvePublic(ctx, h)
		if e != nil {
			return nil, errors.New("cloud DNS rejected")
		}
		for _, ip := range ips {
			conn, e := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
			if e == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, errors.New("cloud connection failed")
	}}
	return &http.Client{Transport: tr, Timeout: 120 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (c *Cloud) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}
func (c *Cloud) cfg(k string) (store.Document, error) {
	d, e := store.ReadOrEmpty(c.Path)
	return store.Object(d[k]), e
}
func (c *Cloud) update(k string, fn func(store.Document)) error {
	return store.UpdateObject(c.Path, func(d store.Document) error {
		x := store.Object(d[k])
		if x == nil {
			x = store.Document{}
			d[k] = x
		}
		fn(x)
		return nil
	})
}
func (c *Cloud) Disconnect(k string) error {
	if k != "yandex" && k != "mailru" && k != "gdrive" {
		return errors.New("unknown cloud")
	}
	return store.UpdateObject(c.Path, func(d store.Document) error { delete(d, k); return nil })
}

type statusError int

func (e statusError) Error() string { return fmt.Sprintf("cloud HTTP %d", int(e)) }
func (c *Cloud) call(ctx context.Context, method, endpoint, auth, ct string, body io.Reader) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, method, endpoint, body)
	if e != nil || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Fragment != "" || req.URL.Port() != "" || !cloudHostAllowed(req.URL.Hostname()) {
		return nil, errors.New("invalid cloud request")
	}
	req.Header.Set("User-Agent", "OnyxPanel-Backup/2.1")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	h := c.HTTP
	if h == nil {
		h = NewCloud(c.Path).HTTP
	}
	res, e := h.Do(req)
	if e != nil {
		return nil, errors.New("cloud unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, statusError(res.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if e != nil || len(b) > 2<<20 {
		return nil, errors.New("invalid cloud response")
	}
	return b, nil
}
func (c *Cloud) object(ctx context.Context, method, endpoint, auth, ct string, body io.Reader) (store.Document, error) {
	b, e := c.call(ctx, method, endpoint, auth, ct, body)
	if e != nil {
		return nil, e
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return store.Document{}, nil
	}
	return decode(b)
}
func query(u string, q url.Values) string {
	if len(q) == 0 {
		return u
	}
	return u + "?" + q.Encode()
}
func (c *Cloud) form(ctx context.Context, endpoint string, q url.Values) (store.Document, error) {
	return c.object(ctx, "POST", endpoint, "", "application/x-www-form-urlencoded", strings.NewReader(q.Encode()))
}

var yt = regexp.MustCompile("^[A-Za-z0-9_.-]{20,}$")

func (c *Cloud) ConnectYandex(ctx context.Context, token string) error {
	token = strings.TrimSpace(token)
	if !yt.MatchString(token) || len(token) > 2048 {
		return errors.New("invalid Yandex token")
	}
	if _, e := c.object(ctx, "GET", yandexAPI+"/", "OAuth "+token, "", nil); e != nil {
		return e
	}
	return c.update("yandex", func(d store.Document) { d["token"] = token; d["connected_at"] = c.now().Unix() })
}
func (c *Cloud) mailGrant(ctx context.Context, q url.Values) (store.Document, error) {
	q.Set("client_id", "cloud-win")
	d, e := c.form(ctx, "https://o2.mail.ru/token", q)
	if e != nil {
		return nil, e
	}
	if store.String(d["access_token"]) == "" {
		return nil, errors.New("Mail.ru authorization rejected")
	}
	return d, nil
}
func (c *Cloud) mailEnvelope(d, out store.Document) {
	d["access_token"] = out["access_token"]
	if store.String(out["refresh_token"]) != "" {
		d["refresh_token"] = out["refresh_token"]
	}
	n := store.Integer(out["expires_in"])
	if n > 0 {
		d["expires_at"] = c.now().Unix() + n - 300
	} else {
		d["expires_at"] = 0
	}
}
func (c *Cloud) ConnectMail(ctx context.Context, email, password string) error {
	email = strings.TrimSpace(email)
	if !strings.Contains(email, "@") || password == "" {
		return errors.New("Mail.ru credentials required")
	}
	out, e := c.mailGrant(ctx, url.Values{"grant_type": {"password"}, "username": {email}, "password": {password}})
	if e != nil {
		return e
	}
	return c.update("mailru", func(d store.Document) {
		delete(d, "refresh_token")
		d["email"] = email
		d["password"] = password
		d["connected_at"] = c.now().Unix()
		c.mailEnvelope(d, out)
	})
}
func (c *Cloud) mailToken(ctx context.Context, d store.Document, force bool) (string, error) {
	pass, email := store.String(d["password"]), store.String(d["email"])
	if email == "" || pass == "" {
		return "", errors.New("Mail.ru disconnected")
	}
	token := store.String(d["access_token"])
	exp := store.Integer(d["expires_at"])
	if !force && token != "" && (exp == 0 || exp-60 > c.now().Unix()) {
		current, e := c.cfg("mailru")
		if e != nil || store.String(current["email"]) != email || store.String(current["password"]) != pass || store.String(current["access_token"]) != token {
			return "", errors.New("Mail.ru configuration changed")
		}
		return token, nil
	}
	var out store.Document
	var e error
	if ref := store.String(d["refresh_token"]); ref != "" && !force {
		out, e = c.mailGrant(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {ref}})
	}
	if out == nil || e != nil {
		out, e = c.mailGrant(ctx, url.Values{"grant_type": {"password"}, "username": {email}, "password": {pass}})
	}
	if e != nil {
		return "", e
	}
	e = store.UpdateObject(c.Path, func(state store.Document) error {
		v := store.Object(state["mailru"])
		if v == nil || store.String(v["email"]) != email || store.String(v["password"]) != pass {
			return errors.New("Mail.ru configuration changed")
		}
		c.mailEnvelope(v, out)
		return nil
	})
	if e != nil {
		return "", e
	}
	return store.String(out["access_token"]), nil
}
func (c *Cloud) SaveGoogleClient(id, secret string) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(secret) == "" {
		return errors.New("Google client required")
	}
	return c.update("gdrive", func(d store.Document) {
		d["client_id"] = strings.TrimSpace(id)
		d["client_secret"] = strings.TrimSpace(secret)
		delete(d, "refresh_token")
	})
}
func (c *Cloud) GoogleOAuthURL(redirect, state string) (string, error) {
	d, e := c.cfg("gdrive")
	if e != nil {
		return "", e
	}
	id := store.String(d["client_id"])
	if id == "" || state == "" {
		return "", errors.New("Google client and OAuth state required")
	}
	return query("https://accounts.google.com/o/oauth2/v2/auth", url.Values{"client_id": {id}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"https://www.googleapis.com/auth/drive.file"}, "access_type": {"offline"}, "prompt": {"consent"}, "state": {state}}), nil
}
func (c *Cloud) googleGrant(ctx context.Context, d store.Document, q url.Values) (store.Document, error) {
	q.Set("client_id", store.String(d["client_id"]))
	q.Set("client_secret", store.String(d["client_secret"]))
	return c.form(ctx, "https://oauth2.googleapis.com/token", q)
}

// Caller must validate session-bound OAuth state before calling.
func (c *Cloud) GoogleExchange(ctx context.Context, redirect, code string) error {
	d, e := c.cfg("gdrive")
	if e != nil {
		return e
	}
	o, e := c.googleGrant(ctx, d, url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {redirect}, "code": {code}})
	if e != nil {
		return e
	}
	ref := store.String(o["refresh_token"])
	if ref == "" {
		return errors.New("Google refresh token absent")
	}
	return store.UpdateObject(c.Path, func(state store.Document) error {
		v := store.Object(state["gdrive"])
		if v == nil || store.String(v["client_id"]) != store.String(d["client_id"]) || store.String(v["client_secret"]) != store.String(d["client_secret"]) {
			return errors.New("Google configuration changed")
		}
		v["refresh_token"] = ref
		return nil
	})
}
func (c *Cloud) googleToken(ctx context.Context, d store.Document) (string, error) {
	if store.String(d["refresh_token"]) == "" {
		return "", errors.New("Google disconnected")
	}
	o, e := c.googleGrant(ctx, d, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {store.String(d["refresh_token"])}})
	if e != nil {
		return "", e
	}
	t := store.String(o["access_token"])
	if t == "" {
		return "", errors.New("Google access token absent")
	}
	current, e := c.cfg("gdrive")
	if e != nil || store.String(current["client_id"]) != store.String(d["client_id"]) || store.String(current["client_secret"]) != store.String(d["client_secret"]) || store.String(current["refresh_token"]) != store.String(d["refresh_token"]) {
		return "", errors.New("Google configuration changed")
	}
	return t, nil
}
func (c *Cloud) Status(ctx context.Context, k string) CloudStatus {
	d, e := c.cfg(k)
	if e != nil || len(d) == 0 {
		return CloudStatus{Detail: "Не подключено"}
	}
	email := ""
	switch k {
	case "yandex":
		var info store.Document
		info, e = c.object(ctx, "GET", yandexAPI+"/", "OAuth "+store.String(d["token"]), "", nil)
		email = store.String(store.Object(info["user"])["login"])
	case "mailru":
		_, e = c.mailToken(ctx, d, false)
		email = store.String(d["email"])
	case "gdrive":
		var t string
		t, e = c.googleToken(ctx, d)
		if e == nil {
			var o store.Document
			o, e = c.object(ctx, "GET", googleAPI+"/about?fields=user", "Bearer "+t, "", nil)
			email = store.String(store.Object(o["user"])["emailAddress"])
		}
	default:
		e = errors.New("unknown cloud")
	}
	if e != nil {
		return CloudStatus{Detail: "Ошибка подключения"}
	}
	return CloudStatus{true, email, "Подключено"}
}
func cloudURL(raw, base string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.Fragment != "" || (!strings.HasSuffix(u.Hostname(), "."+base) && u.Hostname() != base) {
		return nil, errors.New("unsafe cloud upload URL")
	}
	return u, nil
}
func (c *Cloud) Upload(ctx context.Context, k, name string, blob []byte, keep int) error {
	if !backupName(name) || len(blob) > MaxArchive {
		return errors.New("invalid backup upload")
	}
	if keep < 3 {
		keep = 3
	}
	d, e := c.cfg(k)
	if e != nil {
		return e
	}
	switch k {
	case "yandex":
		token := store.String(d["token"])
		if !yt.MatchString(token) {
			return errors.New("Yandex disconnected")
		}
		auth := "OAuth " + token
		_, e = c.object(ctx, "PUT", query(yandexAPI+"/resources", url.Values{"path": {"disk:" + folder}}), auth, "", nil)
		if e != nil && e != statusError(409) {
			return e
		}
		o, e := c.object(ctx, "GET", query(yandexAPI+"/resources/upload", url.Values{"path": {folder + "/" + name}, "overwrite": {"true"}}), auth, "", nil)
		if e != nil {
			return e
		}
		u, e := cloudURL(store.String(o["href"]), "yandex.net")
		if e != nil {
			return e
		}
		if _, e = c.call(ctx, "PUT", u.String(), "", "application/gzip", bytes.NewReader(blob)); e != nil {
			return e
		}
		listing, e := c.object(ctx, "GET", query(yandexAPI+"/resources", url.Values{"path": {"disk:" + folder}, "limit": {"100"}, "sort": {"created"}}), auth, "", nil)
		if e != nil {
			return nil
		}
		prune(store.Array(store.Object(listing["_embedded"])["items"]), keep, "created", func(x store.Document) {
			_, _ = c.call(ctx, "DELETE", query(yandexAPI+"/resources", url.Values{"path": {"disk:" + folder + "/" + store.String(x["name"])}, "permanently": {"true"}}), auth, "", nil)
		})
	case "gdrive":
		token, e := c.googleToken(ctx, d)
		if e != nil {
			return e
		}
		auth := "Bearer " + token
		o, e := c.object(ctx, "GET", query(googleAPI+"/files", url.Values{"q": {"name='OnyxPanel-Backup' and mimeType='application/vnd.google-apps.folder' and trashed=false"}, "fields": {"files(id,name)"}, "pageSize": {"5"}}), auth, "", nil)
		if e != nil {
			return e
		}
		var id string
		if fs := store.Array(o["files"]); len(fs) > 0 {
			id = store.String(store.Object(fs[0])["id"])
		}
		if id == "" {
			o, e = c.object(ctx, "POST", googleAPI+"/files", auth, "application/json", strings.NewReader(`{"name":"OnyxPanel-Backup","mimeType":"application/vnd.google-apps.folder"}`))
			if e != nil {
				return e
			}
			id = store.String(o["id"])
		}
		if !safeID.MatchString(id) {
			return errors.New("invalid Google folder")
		}
		var b bytes.Buffer
		boundary := multipart.NewWriter(io.Discard).Boundary()
		meta, _ := json.Marshal(store.Document{"name": name, "parents": []string{id}})
		fmt.Fprintf(&b, "--%s\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n%s\r\n--%s\r\nContent-Type: application/gzip\r\n\r\n", boundary, meta, boundary)
		b.Write(blob)
		fmt.Fprintf(&b, "\r\n--%s--\r\n", boundary)
		if _, e = c.call(ctx, "POST", "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart", auth, "multipart/related; boundary="+boundary, &b); e != nil {
			return e
		}
		o, e = c.object(ctx, "GET", query(googleAPI+"/files", url.Values{"q": {"'" + id + "' in parents and trashed=false"}, "fields": {"files(id,name,createdTime)"}, "pageSize": {"100"}, "orderBy": {"createdTime desc"}}), auth, "", nil)
		if e == nil {
			prune(store.Array(o["files"]), keep, "createdTime", func(x store.Document) {
				id := store.String(x["id"])
				if safeID.MatchString(id) {
					_, _ = c.call(ctx, "DELETE", googleAPI+"/files/"+id, auth, "", nil)
				}
			})
		}
	case "mailru":
		token, e := c.mailToken(ctx, d, false)
		if e != nil {
			return e
		}
		call := func(cmd string, q, data url.Values) (store.Document, error) {
			if q == nil {
				q = url.Values{}
			}
			q.Set("api", "2")
			q.Set("client_id", "cloud-win")
			q.Set("access_token", token)
			method, ct := "GET", ""
			var body io.Reader
			if data != nil {
				method, ct = "POST", "application/x-www-form-urlencoded"
				body = strings.NewReader(data.Encode())
			}
			o, e := c.object(ctx, method, query("https://cloud.mail.ru/api/v2/"+cmd, q), "", ct, body)
			if e != nil {
				return nil, e
			}
			if store.Integer(o["status"]) != 200 {
				return nil, errors.New("Mail.ru rejected request")
			}
			return store.Object(o["body"]), nil
		}
		_, _ = call("folder/add", nil, url.Values{"home": {folder}})
		b, e := c.call(ctx, "GET", "https://dispatcher.cloud.mail.ru/u", "", "", nil)
		if e != nil {
			return e
		}
		parts := strings.Fields(string(b))
		if len(parts) == 0 {
			return errors.New("empty Mail.ru upload URL")
		}
		u, e := cloudURL(parts[0], "mail.ru")
		if e != nil {
			return e
		}
		q := u.Query()
		q.Set("client_id", "cloud-win")
		q.Set("token", token)
		u.RawQuery = q.Encode()
		b, e = c.call(ctx, "PUT", u.String(), "", "application/octet-stream", bytes.NewReader(blob))
		if e != nil {
			return e
		}
		hash := strings.TrimSpace(string(b))
		if !mailHash.MatchString(hash) {
			return errors.New("invalid Mail.ru upload receipt")
		}
		if _, e = call("file/add", nil, url.Values{"home": {folder + "/" + name}, "hash": {hash}, "size": {fmt.Sprint(len(blob))}, "conflict": {"rename"}}); e != nil {
			return e
		}
		if o, e := call("folder/files", url.Values{"home": {folder}}, nil); e == nil {
			prune(store.Array(o["list"]), keep, "mtime", func(x store.Document) {
				_, _ = call("file/remove", nil, url.Values{"home": {folder + "/" + store.String(x["name"])}})
			})
		}
	default:
		return errors.New("unknown cloud")
	}
	return nil
}

var safeID = regexp.MustCompile("^[A-Za-z0-9_-]+$")
var mailHash = regexp.MustCompile("^[A-F0-9]{40}$")

func prune(items []any, keep int, key string, remove func(store.Document)) {
	var f []store.Document
	for _, it := range items {
		d := store.Object(it)
		if backupName(store.String(d["name"])) {
			f = append(f, d)
		}
	}
	sort.Slice(f, func(i, j int) bool {
		if key == "mtime" {
			return store.Integer(f[i][key]) > store.Integer(f[j][key])
		}
		return store.String(f[i][key]) > store.String(f[j][key])
	})
	for i := keep; i < len(f); i++ {
		remove(f[i])
	}
}
