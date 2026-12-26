package store

import (
	"fmt"
	"path/filepath"
	"testing"
)

func fixture(b *testing.B) string {
	p := filepath.Join(b.TempDir(), "traffic.json")
	data := Document{}
	for i := 0; i < 2000; i++ {
		data[fmt.Sprintf("profile-%04d", i)] = Document{"up": int64(i) * 1000, "down": int64(i) * 2000, "last_change": 1700000000, "service_active": true}
	}
	if e := AtomicJSON(p, data); e != nil {
		b.Fatal(e)
	}
	return p
}
func BenchmarkReadObject(b *testing.B) {
	p := fixture(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, e := ReadObject(p); e != nil {
			b.Fatal(e)
		}
	}
}
func BenchmarkCacheReadObject(b *testing.B) {
	p := fixture(b)
	cache := &Cache{}
	if _, e := cache.ReadObject(p); e != nil {
		b.Fatal(e)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, e := cache.ReadObject(p); e != nil {
			b.Fatal(e)
		}
	}
}
