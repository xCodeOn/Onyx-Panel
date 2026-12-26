package publicsub

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

func sortNodes(nodes []Node) []Node {
	out := append([]Node(nil), nodes...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].LatencyMS, out[j].LatencyMS
		if a == nil {
			return false
		}
		if b == nil {
			return true
		}
		return *a < *b
	})
	return out
}

type cacheEntry struct {
	links   []string
	expires time.Time
}
type RemoteCache struct {
	mu         sync.Mutex
	items      map[string]cacheEntry
	generation uint64
}

func NewRemoteCache() *RemoteCache { return &RemoteCache{items: map[string]cacheEntry{}} }

// Revision must change whenever a node's identity, credentials or profile
// configuration changes. New device/subscription ID and protocol changes
// naturally change cache keys. Empty revision disables caching.
func (c *RemoteCache) get(ctx context.Context, now time.Time, node Node, fed string, protocols []string, remote func(context.Context, Node, string, []string) ([]string, error)) ([]string, error) {
	if node.ID == "" || len(node.ID) > 128 || len(node.Revision) > 128 || strings.ContainsAny(node.ID+node.Revision, "\x00\n\r") || !subToken.MatchString(fed) {
		return nil, errors.New("invalid remote identity")
	}
	key := node.ID + "\x00" + node.Revision + "\x00" + fed + "\x00" + strings.Join(protocols, ",")
	c.mu.Lock()
	generation := c.generation
	c.mu.Unlock()
	if node.Revision != "" {
		c.mu.Lock()
		if v, ok := c.items[key]; ok && now.Before(v.expires) {
			links := append([]string(nil), v.links...)
			c.mu.Unlock()
			return links, nil
		}
		delete(c.items, key)
		c.mu.Unlock()
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	links, e := remote(rctx, node, fed, append([]string(nil), protocols...))
	if e != nil {
		return nil, errors.New("remote profile unavailable")
	}
	if len(links) > 12 {
		return nil, errors.New("remote response too large")
	}
	for _, link := range links {
		if !validLink(link) {
			return nil, errors.New("invalid remote profile")
		}
	}
	if node.Revision != "" && len(links) > 0 {
		c.mu.Lock()
		for k, v := range c.items {
			if !now.Before(v.expires) {
				delete(c.items, k)
			}
		}
		if c.generation != generation {
			c.mu.Unlock()
			return nil, errors.New("remote cache invalidated")
		}
		if len(c.items) < 512 {
			c.items[key] = cacheEntry{append([]string(nil), links...), now.Add(30 * time.Second)}
		}
		c.mu.Unlock()
	}
	return links, nil
}

// Invalidate removes cached remote credentials after device/account/node
// revocation or other access/configuration changes. Call before reporting success.
func (h *Handler) InvalidateRemote() {
	h.cache.mu.Lock()
	clear(h.cache.items)
	h.cache.generation++
	h.cache.mu.Unlock()
}
