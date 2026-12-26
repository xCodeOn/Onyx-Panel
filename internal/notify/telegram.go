// Package notify implements Telegram configuration and bounded outbound delivery.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

var Events = []string{"expiry", "logins", "cascades", "backups", "openflux", "alerts", "limits", "censorship", "scanners"}

type Config struct {
	Token, Chat        string
	Events             map[string]bool
	QuietEnabled       bool
	QuietFrom, QuietTo int
}

var tokenRE = regexp.MustCompile("^[0-9]+:[A-Za-z0-9_-]+$")

func Normalize(d store.Document) Config {
	e, q := store.Object(d["events"]), store.Object(d["quiet"])
	c := Config{Token: strings.TrimSpace(store.String(d["token"])), Chat: strings.TrimSpace(store.String(d["chat"])), Events: map[string]bool{}, QuietEnabled: store.Boolean(q["enabled"]), QuietFrom: clamp(int(store.Integer(q["from"]))), QuietTo: clamp(int(store.Integer(q["to"])))}
	for _, k := range Events {
		v, ok := e[k]
		c.Events[k] = !ok || store.Boolean(v)
	}
	return c
}
func clamp(i int) int {
	if i < 0 {
		return 0
	}
	if i > 23 {
		return 23
	}
	return i
}
func (c Config) Configured() bool { return c.Token != "" && c.Chat != "" }

// Merge keeps unknown configuration fields and never returns secrets in status.
func (c Config) Merge(d store.Document) store.Document {
	if d == nil {
		d = store.Document{}
	}
	d["token"] = c.Token
	d["chat"] = c.Chat
	e := store.Object(d["events"])
	if e == nil {
		e = store.Document{}
		d["events"] = e
	}
	for _, k := range Events {
		e[k] = c.Events[k]
	}
	q := store.Object(d["quiet"])
	if q == nil {
		q = store.Document{}
		d["quiet"] = q
	}
	q["enabled"] = c.QuietEnabled
	q["from"] = clamp(c.QuietFrom)
	q["to"] = clamp(c.QuietTo)
	return d
}
func (c Config) Quiet(now time.Time) bool {
	if !c.QuietEnabled || c.QuietFrom == c.QuietTo {
		return false
	}
	h := now.Hour()
	if c.QuietFrom > c.QuietTo {
		return h >= c.QuietFrom || h < c.QuietTo
	}
	return h >= c.QuietFrom && h < c.QuietTo
}

type Doer interface {
	Do(*http.Request) (*http.Response, error)
}
type Client struct{ HTTP Doer }

const telegramHost = "api.telegram.org"

type telegramDial func(context.Context, string, string) (net.Conn, error)

// Use a dedicated TLS transport: no ambient proxy, no redirect, DNS pinning
// for every new connection, and reject the entire mixed/private answer.
func telegramTransport(resolve nodes.Resolver, dial telegramDial) *http.Transport {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	resolver := nodes.NewClient(nil, resolve)
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != telegramHost+":443" {
				return nil, errors.New("Telegram destination rejected")
			}
			ips, e := resolver.ResolvePublic(ctx, telegramHost)
			if e != nil {
				return nil, errors.New("Telegram DNS unavailable")
			}
			for _, ip := range ips {
				if !nodes.PublicIP(ip) {
					return nil, errors.New("Telegram destination rejected")
				}
				c, e := dial(ctx, "tcp", net.JoinHostPort(ip.String(), "443"))
				if e == nil {
					return c, nil
				}
				if ctx.Err() != nil {
					break
				}
			}
			return nil, errors.New("Telegram unavailable")
		},
		TLSClientConfig:     &tls.Config{ServerName: telegramHost, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout: 60 * time.Second, MaxIdleConns: 4, MaxIdleConnsPerHost: 2, MaxConnsPerHost: 4, MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2: true,
	}
}
func NewClient() *Client {
	return &Client{HTTP: &http.Client{Transport: telegramTransport(nil, nil), Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}
func (c *Client) post(ctx context.Context, token, method, contentType string, body io.Reader) (store.Document, error) {
	if !tokenRE.MatchString(token) || len(token) > 256 {
		return nil, errors.New("invalid Telegram token")
	}
	switch method {
	case "getMe", "sendMessage", "sendDocument":
	default:
		return nil, errors.New("invalid Telegram operation")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "POST", "https://api.telegram.org/bot"+token+"/"+method, body)
	if e != nil {
		return nil, errors.New("Telegram request failed")
	}
	req.Header.Set("Content-Type", contentType)
	client := c.HTTP
	if client == nil {
		client = NewClient().HTTP
	}
	res, e := client.Do(req)
	if e != nil || res == nil || res.Body == nil {
		return nil, errors.New("Telegram unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, errors.New("Telegram rejected request")
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
	if e != nil || len(b) > 1<<20 {
		return nil, errors.New("Telegram response too large")
	}
	var d store.Document
	if json.Unmarshal(b, &d) != nil || d["ok"] != true {
		return nil, errors.New("Telegram rejected request")
	}
	return d, nil
}
func (c *Client) GetMe(ctx context.Context, token string) (store.Document, error) {
	return c.post(ctx, token, "getMe", "application/x-www-form-urlencoded", strings.NewReader(""))
}
func (c *Client) SendMessage(ctx context.Context, token, chat, text string) error {
	chat = strings.TrimSpace(chat)
	if !validChat(chat) {
		return errors.New("invalid Telegram chat")
	}
	// Bound allocation even if the caller supplied an enormous message.
	if !utf8.ValidString(text) {
		return errors.New("invalid Telegram text")
	}
	count := 0
	for i := range text {
		if count == 3500 {
			text = text[:i]
			break
		}
		count++
	}
	_, e := c.post(ctx, token, "sendMessage", "application/x-www-form-urlencoded", strings.NewReader(url.Values{"chat_id": {chat}, "text": {text}, "disable_web_page_preview": {"true"}}.Encode()))
	return e
}

func validChat(chat string) bool {
	return len(chat) > 0 && len(chat) <= 256 && !strings.ContainsAny(chat, "\r\n\x00")
}

var archiveName = regexp.MustCompile("^[A-Za-z0-9_-]+\\.tar\\.gz$")

func (c *Client) SendDocument(ctx context.Context, token, chat, name string, data []byte) error {
	if !archiveName.MatchString(name) || len(name) > 128 || !validChat(strings.TrimSpace(chat)) || len(data) > 12<<20 {
		return errors.New("invalid Telegram document")
	}
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	if e := w.WriteField("chat_id", strings.TrimSpace(chat)); e != nil {
		return e
	}
	part, e := w.CreateFormFile("document", name)
	if e != nil {
		return e
	}
	if _, e = part.Write(data); e != nil {
		return e
	}
	if e = w.Close(); e != nil {
		return e
	}
	_, e = c.post(ctx, token, "sendDocument", w.FormDataContentType(), &b)
	return e
}
func (c *Client) Notify(ctx context.Context, cfg Config, event, text string, now time.Time) (bool, error) {
	if !cfg.Configured() || !cfg.Events[event] || (event != "alerts" && cfg.Quiet(now)) {
		return false, nil
	}
	e := c.SendMessage(ctx, cfg.Token, cfg.Chat, text)
	return e == nil, e
}
