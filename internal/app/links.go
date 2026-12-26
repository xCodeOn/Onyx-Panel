package app

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type NativeLinks struct {
	Paths               store.Paths
	Domain, MTProtoHost string
	Clock               func() time.Time
}

func smallText(path string) string {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() > 4096 {
		return ""
	}
	f, e := os.Open(path)
	if e != nil {
		return ""
	}
	defer f.Close()
	current, e := f.Stat()
	if e != nil || !os.SameFile(st, current) {
		return ""
	}
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(b) > 4096 {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func (n NativeLinks) Link(ctx context.Context, user, state store.Document, users []any) (string, error) {
	if e := ctx.Err(); e != nil {
		return "", e
	}
	now := time.Now()
	if n.Clock != nil {
		now = n.Clock()
	}
	loc, _ := store.ReadOrEmpty(filepath.Join(n.Paths.StateDir, "location.json"))
	prefix, _ := protocols.LocationPrefix(loc)
	uid := store.String(user["id"])
	if uid == "" {
		uid = store.String(user["secret"])
	}
	fp := protocols.FingerprintFor(uid, protocols.NormalizeBypass(store.Object(state["bypass"])), now)
	cfg := protocols.LinkConfig{Domain: n.Domain, MTProtoHost: n.MTProtoHost, XrayPath: smallText(filepath.Join(n.Paths.ConfigDir, "xray-path")), LocationPrefix: prefix, Fingerprint: fp}
	if smallText(filepath.Join(n.Paths.ConfigDir, "unbound.enabled")) != "" {
		cfg.AdblockEnabled = true
	}
	return protocols.ProxyLink(cfg, user, maps(users))
}
