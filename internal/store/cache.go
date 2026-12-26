package store

import (
	"os"
	"sync"
	"syscall"
)

type fileKey struct {
	Dev, Ino           uint64
	Size, MTime, CTime int64
}

func cacheKey(info os.FileInfo) (fileKey, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return fileKey{}, false
	}
	return fileKey{Dev: st.Dev, Ino: st.Ino, Size: info.Size(), MTime: info.ModTime().UnixNano(), CTime: st.Ctim.Sec*1e9 + st.Ctim.Nsec}, true
}

type record struct {
	key   fileKey
	value Document
}

// Cache stores immutable parsed JSON snapshots. Returned documents are
// independent copies; writes from another process invalidate by inode/mtime/
// ctime/size. Bound the number of entries to avoid unbounded memory.
type Cache struct {
	mu      sync.RWMutex
	entries map[string]record
}

func clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		d := make(Document, len(x))
		for k, v := range x {
			d[k] = clone(v)
		}
		return d
	case []any:
		a := make([]any, len(x))
		for i, v := range x {
			a[i] = clone(v)
		}
		return a
	default:
		return x // parsed scalar values are immutable
	}
}
func (c *Cache) ReadObject(path string) (Document, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	key, valid := cacheKey(info)
	if !valid {
		return ReadObject(path)
	}
	c.mu.RLock()
	hit, ok := c.entries[path]
	c.mu.RUnlock()
	if ok && hit.key == key {
		return clone(hit.value).(Document), nil
	}
	value, e := ReadObject(path)
	if e != nil {
		return nil, e
	}
	// A concurrent replacement during the read means this snapshot must not
	// enter the cache under the replacement's metadata.
	after, e := os.Lstat(path)
	if e == nil {
		k2, valid := cacheKey(after)
		if valid && k2 == key {
			c.mu.Lock()
			if c.entries == nil || len(c.entries) >= 32 {
				c.entries = make(map[string]record)
			}
			c.entries[path] = record{key: key, value: value}
			c.mu.Unlock()
		}
	}
	return clone(value).(Document), nil
}
