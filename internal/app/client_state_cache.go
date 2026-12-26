package app

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

const clientStateTTL = 5 * time.Second
const clientStateMaxRaw = 1 << 20
const clientStateMaxCompressed = 1 << 20

// All persisted inputs read by buildClientsState. Additional node/health
// revisions include the native persisted live snapshot. The time deadline
// additionally prevents a fresh remote activity record surviving its expiry.
const clientStateRevisionFiles = 10

type clientFileRevision struct {
	exists             bool
	device, inode      uint64
	size, mtime, ctime int64
}
type clientStateRevision [clientStateRevisionFiles]clientFileRevision

func clientFileStat(path string) (clientFileRevision, bool) {
	info, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return clientFileRevision{}, true
	}
	if e != nil || !info.Mode().IsRegular() || info.Size() > store.MaxJSONSize {
		return clientFileRevision{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return clientFileRevision{}, false
	}
	return clientFileRevision{exists: true, device: st.Dev, inode: st.Ino, size: info.Size(), mtime: info.ModTime().UnixNano(), ctime: st.Ctim.Sec*1e9 + st.Ctim.Nsec}, true
}
func (a *App) clientStateRevision() (clientStateRevision, bool) {
	s := a.state
	paths := [clientStateRevisionFiles]string{s.Users, s.Data, s.Traffic, s.TrafficHistory, s.TrafficMonth, filepath.Join(s.StateDir, "warp.json"), a.liveNodes().Registry, filepath.Join(s.StateDir, "nodes-traffic.json"), filepath.Join(s.StateDir, "nodes-live.json"), filepath.Join(s.StateDir, "openflux-health.json")}
	var rev clientStateRevision
	for i, p := range paths {
		v, ok := clientFileStat(p)
		if !ok {
			return rev, false
		}
		rev[i] = v
	}
	return rev, true
}

// Cache remains valid until the first time-dependent change in any record,
// not merely five seconds after build. The active predicate uses integer Unix
// seconds and <=90, so last_change+91 is its exact false boundary.
func clientStateDeadline(now time.Time, panel, traffic store.Document) time.Time {
	end := now.Add(clientStateTTL)
	minTime := func(t time.Time) {
		if t.After(now) && t.Before(end) {
			end = t
		}
	}
	n := now.UTC()
	minTime(time.Date(n.Year(), n.Month()+1, 1, 0, 0, 0, 0, time.UTC))
	for _, item := range traffic {
		d := store.Object(item)
		last := store.Integer(d["last_change"])
		if store.Boolean(d["service_active"]) && last > 0 && last <= math.MaxInt64-91 && last+91 > now.Unix() {
			minTime(time.Unix(last+91, 0))
		}
	}
	// Expiry enforcement changes persisted enabled/access state in the expiry
	// worker. Invalidate conservatively at the scheduled expiration too, even
	// before the worker commits its revision. No change to underlying semantics.
	for _, value := range store.Object(panel["expires"]) {
		if seconds := store.Integer(value); seconds > now.Unix() {
			minTime(time.Unix(seconds, 0))
		}
	}
	return end
}

type clientStateResponse struct {
	revision        clientStateRevision
	built, deadline time.Time
	raw, compressed []byte
}
type clientStateCache struct {
	mu sync.Mutex
	// Two supported locales and two authorized roles. No session-specific
	// secrets are present, nor is authentication itself cached. Exactly four
	// slots, each bounded by the two byte limits.
	entries [4]*clientStateResponse
}

func clientCacheSlot(lang string, role httpcore.Role) int {
	n := 0
	if lang == "en" {
		n++
	}
	if role == httpcore.Observer {
		n += 2
	}
	return n
}
func clientStateAcceptGzip(header string) bool {
	// Matches httpcore's Accept-Encoding policy. No implicit wildcard gzip.
	for _, part := range strings.Split(header, ",") {
		pieces := strings.Split(part, ";")
		if strings.ToLower(strings.TrimSpace(pieces[0])) != "gzip" {
			continue
		}
		q := 1.0
		for _, p := range pieces[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				f, e := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if e != nil {
					return false
				}
				q = f
			}
		}
		return q > 0 && q <= 1
	}
	return false
}
func clientStateCompress(raw []byte) []byte {
	if len(raw) <= 2048 {
		return nil
	}
	var buf bytes.Buffer
	z, e := gzip.NewWriterLevel(&buf, gzip.DefaultCompression)
	if e != nil {
		return nil
	}
	if _, e = z.Write(raw); e != nil {
		_ = z.Close()
		return nil
	}
	if e = z.Close(); e != nil {
		return nil
	}
	return buf.Bytes()
}
func (a *App) clientsState(q *httpcore.Request) {
	// Router performs fresh session/role authorization on every request.
	lang := ui.NegotiateLanguage(q.HTTP.Header.Get("Accept-Language"))
	index := clientCacheSlot(lang, q.Principal.Role)
	cached, e := a.clientStateCached(index, lang)
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	// Router installed all standard security headers before authorization.
	// Set same JSON MIME, no-store, private and encoding negotiation as normal
	// writeJSON. No public browser/intermediary cache or shared ETag.
	h := q.Writer.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Vary", "Accept-Encoding")
	h.Set("Cache-Control", "no-store, private")
	data := cached.raw
	if clientStateAcceptGzip(q.HTTP.Header.Get("Accept-Encoding")) && len(data) > 2048 {
		// Very large uncached responses are passed to the existing streaming path.
		if cached.compressed == nil {
			httpcore.WriteText(q.Writer, q.HTTP, 200, "application/json; charset=utf-8", string(data))
			return
		}
		data = cached.compressed
		h.Set("Content-Encoding", "gzip")
	}
	h.Set("Content-Length", strconv.Itoa(len(data)))
	q.Writer.WriteHeader(http.StatusOK)
	_, _ = q.Writer.Write(data)
}
func (a *App) clientStateCached(index int, lang string) (*clientStateResponse, error) {
	c := &a.clientStateCache
	c.mu.Lock()
	defer c.mu.Unlock()
	var response *clientStateResponse
	// Build only one representation at a time; stat inside the mutex so a
	// request waiting behind a writer does not use a previous revision.
	for attempt := 0; attempt < 2; attempt++ {
		now := a.now()
		rev, valid := a.clientStateRevision()
		if hit := c.entries[index]; valid && a.fluxStateCacheSafe() && hit != nil && hit.revision == rev && !now.Before(hit.built) && now.Before(hit.deadline) {
			return hit, nil
		}
		c.entries[index] = nil
		doc, deadline, cacheable, e := a.buildClientsState(now)
		if e != nil {
			return nil, e
		}
		raw, e := json.Marshal(ui.TranslateJSON(lang, doc))
		if e != nil {
			return nil, fmt.Errorf("encode clients state: %w", e)
		}
		response = &clientStateResponse{revision: rev, built: now, deadline: deadline, raw: raw}
		if len(raw) <= clientStateMaxRaw {
			response.compressed = clientStateCompress(raw)
		}
		after, stable := a.clientStateRevision()
		// Never publish under a new inode/time if atomic state mutation raced the
		// read. Retry once for stability, then serve uncached without retaining it.
		if valid && stable && after != rev {
			continue
		}
		if valid && stable && cacheable && len(raw) <= clientStateMaxRaw && len(response.compressed) <= clientStateMaxCompressed && a.now().Before(deadline) {
			c.entries[index] = response
		}
		return response, nil
	}
	return response, nil
}
