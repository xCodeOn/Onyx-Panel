package app

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestComponentDrainProbeExactReceipt(t *testing.T) {
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	id := strings.Repeat("a", 32)
	digest := strings.Repeat("b", 64)
	p := ComponentDrainProbe{Root: root, Domain: "example.test", Prefix: "/panel-test", Version: "4.0.0", BinarySHA256: digest}
	p.Transport = fluxRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "http://127.0.0.1:8090/panel-test/__drain-health" || r.Host != "example.test" || r.Method != "GET" {
			t.Fatal("unexpected drain request")
		}
		h := make(http.Header)
		h.Set("X-Onyx-Maintenance-ID", id)
		h.Set("X-Onyx-Version", "4.0.0")
		h.Set("X-Onyx-Binary-SHA256", digest)
		return &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(strings.NewReader("OK"))}, nil
	})
	if e := p.Verify(context.Background(), id); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if e := p.Verify(ctx, strings.Repeat("c", 32)); e == nil {
		t.Fatal("wrong drain ID accepted")
	}
	p.Root = "/"
	if e := p.Verify(context.Background(), id); e == nil {
		t.Fatal("production gate bypass")
	}
}
