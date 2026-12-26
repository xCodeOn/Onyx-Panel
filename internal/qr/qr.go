// MIT — bounded in-process QR renderer; no subprocess or network.
package qr

import (
	"crypto/sha256"
	"errors"
	"sync"

	qrcode "github.com/skip2/go-qrcode"
)

const Capacity = 256

type Cache struct {
	mu    sync.Mutex
	items map[[32]byte][]byte
	order [][32]byte
}

func (c *Cache) PNG(link string) ([]byte, error) {
	if len(link) == 0 || len(link) > 4096 {
		return nil, errors.New("invalid QR payload")
	}
	key := sha256.Sum256([]byte(link))
	c.mu.Lock()
	if v, ok := c.items[key]; ok {
		b := append([]byte(nil), v...)
		c.mu.Unlock()
		return b, nil
	}
	c.mu.Unlock()
	b, e := qrcode.Encode(link, qrcode.Medium, 256)
	if e != nil {
		return nil, errors.New("QR payload cannot be encoded")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.items == nil {
		c.items = make(map[[32]byte][]byte)
	}
	if v, ok := c.items[key]; ok {
		return append([]byte(nil), v...), nil
	}
	if len(c.order) >= Capacity {
		delete(c.items, c.order[0])
		c.order = c.order[1:]
	}
	c.items[key] = append([]byte(nil), b...)
	c.order = append(c.order, key)
	return b, nil
}
