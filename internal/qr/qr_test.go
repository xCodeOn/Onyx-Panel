package qr

import (
	"bytes"
	"image/png"
	"strings"
	"testing"
)

func TestQRPNGAndBounds(t *testing.T) {
	var c Cache
	b, e := c.PNG("vless://fixture@example.test:443")
	if e != nil {
		t.Fatal(e)
	}
	img, e := png.Decode(bytes.NewReader(b))
	if e != nil || img.Bounds().Dx() != 256 {
		t.Fatal("not a QR PNG")
	}
	b[0] = 0
	again, e := c.PNG("vless://fixture@example.test:443")
	if e != nil || again[0] != 137 {
		t.Fatal("cache mutable")
	}
	if _, e = c.PNG(strings.Repeat("x", 4097)); e == nil {
		t.Fatal("oversized QR")
	}
}
