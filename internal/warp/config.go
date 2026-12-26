// Package warp contains WireGuard profile parsing and Xray configuration
// generation only. Registration/runtime tests require a separate adapter.
package warp

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const Path = "/var/lib/onyx-panel/warp.json"
const PeerPublicKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
const DefaultEndpoint = "engage.cloudflareclient.com:2408"
const DefaultAddress = "172.16.0.2"
const MTU = 1280

var hostRE = regexp.MustCompile("^[A-Za-z0-9._-]+$")
var hexRE = regexp.MustCompile("^[0-9a-fA-F]{2,6}$")

func clone(d store.Document) store.Document {
	n := store.Document{}
	for k, v := range d {
		n[k] = v
	}
	return n
}
func defaultStr(v any, def string) string {
	s := store.String(v)
	if s == "" {
		return def
	}
	return s
}
func Load(path string) (store.Document, error) {
	d, e := store.ReadOrEmpty(path)
	if e != nil {
		return nil, e
	}
	if store.Array(d["users"]) == nil {
		d["users"] = []any{}
	}
	return d, nil
}
func Configured(d store.Document) bool {
	return store.String(d["private_key"]) != "" && defaultStr(d["peer_public_key"], PeerPublicKey) != ""
}
func validKey(s string) bool {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	return e == nil && len(b) == 32
}
func Normalize(d store.Document) (store.Document, error) {
	n := clone(d)
	peer := defaultStr(n["peer_public_key"], PeerPublicKey)
	if !validKey(store.String(n["private_key"])) || !validKey(peer) {
		return nil, errors.New("invalid WireGuard key")
	}
	n["peer_public_key"] = peer
	endpoint := defaultStr(n["endpoint"], DefaultEndpoint)
	h, p, e := net.SplitHostPort(endpoint)
	port, err := strconv.Atoi(p)
	if e != nil || err != nil || port < 1 || port > 65535 || !hostRE.MatchString(h) {
		return nil, errors.New("invalid WireGuard endpoint")
	}
	n["endpoint"] = endpoint
	addr := strings.Split(defaultStr(n["address"], DefaultAddress), "/")[0]
	if net.ParseIP(addr) == nil {
		return nil, errors.New("invalid WireGuard address")
	}
	n["address"] = addr
	if r, ok := n["reserved"]; ok && r != nil {
		a := store.Array(r)
		if aa, ok := r.([]int); ok {
			a = []any{}
			for _, b := range aa {
				a = append(a, b)
			}
		}
		out := []any{}
		valid := len(a) >= 1 && len(a) <= 3
		for _, v := range a {
			i := store.Integer(v)
			switch x := v.(type) {
			case int, int64, int32, uint8, uint16, uint32:
			case json.Number:
				if _, e := x.Int64(); e != nil {
					valid = false
				}
			default:
				valid = false
			}
			if i < 0 || i > 255 {
				valid = false
			}
			out = append(out, i)
		}
		if !valid {
			out = []any{}
		}
		n["reserved"] = out
	}
	if store.Array(n["users"]) == nil {
		n["users"] = []any{}
	}
	return n, nil
}
func Keypair() (string, string, error) {
	k, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return "", "", e
	}
	b := k.Bytes()
	b[0] &= 248
	b[31] &= 127
	b[31] |= 64
	return base64.StdEncoding.EncodeToString(b), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
func Import(previous store.Document, text string) (store.Document, error) {
	if len(text) > 64<<10 {
		return nil, errors.New("WireGuard profile too large")
	}
	sections := map[string]map[string]string{}
	current := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			current = strings.ToLower(strings.TrimSpace(strings.Trim(line, "[]")))
			if sections[current] == nil {
				sections[current] = map[string]string{}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && current != "" {
			sections[current][strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	i, p := sections["interface"], sections["peer"]
	d := clone(previous)
	d["private_key"] = i["privatekey"]
	d["peer_public_key"] = defaultStr(p["publickey"], PeerPublicKey)
	d["address"] = strings.Split(strings.Split(i["address"], ",")[0], "/")[0]
	d["endpoint"] = defaultStr(p["endpoint"], DefaultEndpoint)
	d["reserved"] = []any{}
	d["client_id"] = ""
	d["registered_at"] = 0
	d["exit_ip"] = ""
	d["checked_at"] = 0
	return Normalize(d)
}
func Registration(previous, payload store.Document, private string, now time.Time) (store.Document, error) {
	config := store.Object(payload["config"])
	if config == nil {
		config = payload
	}
	iface := store.Object(config["interface"])
	addr := store.Object(iface["addresses"])
	peers := store.Array(config["peers"])
	peer := store.Document{}
	if len(peers) > 0 {
		peer = store.Object(peers[0])
	}
	ends := store.Object(peer["endpoint"])
	endpoint := store.String(ends["host"])
	if endpoint == "" {
		v4 := store.String(ends["v4"])
		host := "engage.cloudflareclient.com"
		if h, _, e := net.SplitHostPort(v4); e == nil {
			host = h
		}
		port := int64(2408)
		if ports := store.Array(ends["ports"]); len(ports) > 0 {
			port = store.Integer(ports[0])
		}
		endpoint = net.JoinHostPort(host, strconv.FormatInt(port, 10))
	}
	client := store.String(config["client_id"])
	var reserved []any
	if b, e := base64.RawURLEncoding.DecodeString(strings.TrimRight(client, "=")); e == nil {
		for i, n := range b {
			if i == 3 {
				break
			}
			reserved = append(reserved, int(n))
		}
	} else if hexRE.MatchString(client) {
		if b, e := hex.DecodeString(client); e == nil {
			for _, n := range b {
				reserved = append(reserved, int(n))
			}
		}
	}
	d := clone(previous)
	d["private_key"] = private
	d["peer_public_key"] = defaultStr(peer["public_key"], PeerPublicKey)
	d["address"] = defaultStr(addr["v4"], DefaultAddress)
	d["endpoint"] = endpoint
	d["reserved"] = reserved
	d["client_id"] = client
	d["registered_at"] = now.Unix()
	d["exit_ip"] = ""
	d["checked_at"] = 0
	return Normalize(d)
}
func Outbound(state store.Document) (store.Document, error) {
	d, e := Normalize(state)
	if e != nil {
		return nil, e
	}
	s := store.Document{"secretKey": d["private_key"], "address": []any{d["address"]}, "peers": []any{store.Document{"publicKey": d["peer_public_key"], "endpoint": d["endpoint"]}}, "mtu": MTU}
	if len(store.Array(d["reserved"])) > 0 {
		s["reserved"] = d["reserved"]
	}
	return store.Document{"tag": "warp", "protocol": "wireguard", "settings": s}, nil
}
func Additions(state store.Document, uids []string) ([]store.Document, []store.Document, error) {
	ids := []string{}
	seen := map[string]bool{}
	for _, id := range uids {
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, "panel:"+id)
		}
	}
	if !Configured(state) || len(ids) == 0 {
		return nil, nil, nil
	}
	o, e := Outbound(state)
	if e != nil {
		return nil, nil, e
	}
	return []store.Document{o}, []store.Document{{"type": "field", "user": ids, "outboundTag": "warp"}}, nil
}
func SetUsers(path string, uids []string, on bool) ([]string, error) {
	var users []string
	e := store.UpdateObject(path, func(d store.Document) error {
		seen := map[string]bool{}
		for _, v := range store.Array(d["users"]) {
			if id, ok := v.(string); ok && id != "" && !seen[id] {
				users = append(users, id)
				seen[id] = true
			}
		}
		for _, id := range uids {
			if id == "" {
				continue
			}
			if on && !seen[id] {
				users = append(users, id)
				seen[id] = true
			}
			if !on && seen[id] {
				for i, v := range users {
					if id == v {
						users = append(users[:i], users[i+1:]...)
						break
					}
				}
				delete(seen, id)
			}
		}
		if users == nil {
			users = []string{}
		}
		d["users"] = users
		return nil
	})
	return users, e
}
func HasUsers(state store.Document, uids []string) bool {
	seen := map[string]bool{}
	for _, v := range store.Array(state["users"]) {
		if id, ok := v.(string); ok {
			seen[id] = true
		}
	}
	for _, id := range uids {
		if seen[id] {
			return true
		}
	}
	return false
}

type Check struct {
	OK              bool
	ExitIP, Message string
	CheckedAt       int64
}

func RecordCheck(path string, r Check, now time.Time) error {
	if r.CheckedAt == 0 {
		r.CheckedAt = now.Unix()
	}
	return store.UpdateObject(path, func(d store.Document) error { d["exit_ip"] = r.ExitIP; d["checked_at"] = r.CheckedAt; return nil })
}

// Controller explicitly separates remote registration and local runtime probes.
type Controller interface {
	Register(context.Context, string) (store.Document, error)
	Check(context.Context, store.Document) (Check, error)
}
