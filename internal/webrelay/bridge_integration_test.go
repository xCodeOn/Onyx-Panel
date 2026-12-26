package webrelay

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Optional real Chromium over the actual candidate relay TLS listener with
// synthetic loopback backends. No production service or public TLS surface.
func TestBridgeChromiumRealCandidateOptIn(t *testing.T) {
	if os.Getenv("ONYX_BRIDGE_REAL_BROWSER_TEST") != "1" {
		t.Skip("explicit real candidate browser fixture opt-in")
	}
	for _, mode := range []string{"https", "https-lanes", "websocket", "websocket-lanes"} {
		t.Run(mode, func(t *testing.T) {
			site := t.TempDir()
			if e := os.WriteFile(filepath.Join(site, "index.html"), []byte("ordinary local fixture"), 0600); e != nil {
				t.Fatal(e)
			}
			listener, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer listener.Close()
			go func() {
				for {
					conn, e := listener.Accept()
					if e != nil {
						return
					}
					go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
				}
			}()
			cfg := &Config{PublicHostname: "proxy.localhost", PublicDir: site, Limits: defaultRelayLimits(), Timeouts: RelayTimeouts{ReconnectGrace: time.Minute, LongPoll: 500 * time.Millisecond, BackendDial: time.Second},
				Profiles: []Profile{{Name: "fixture", SecretBytes: []byte("0123456789abcdef"), Backend: listener.Addr().String(), CarrierMode: mode}}}
			h, e := NewHandler(cfg)
			if e != nil {
				t.Fatal(e)
			}
			defer h.Close()
			server := httptest.NewTLSServer(h)
			defer server.Close()
			_, port, e := net.SplitHostPort(server.Listener.Addr().String())
			if e != nil {
				t.Fatal(e)
			}
			cap := BridgeCapability(cfg.PublicHostname, cfg.Profiles[0].SecretBytes)
			// Real loopback parent instead of intercepted response: Chromium's
			// local-network policy correctly blocks a synthetic/public address-space
			// parent from framing a real local fixture.
			parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, `<!doctype html><iframe id="proxy"></iframe><script>
    window.received=[];const frame=document.getElementById("proxy");
    frame.addEventListener("load",()=>{if(window.p||frame.contentDocument?.URL==="about:blank")return;const m=new MessageChannel();window.p=m.port1;
    p.onmessage=e=>received.push(e.data instanceof ArrayBuffer?Array.from(new Uint8Array(e.data)):e.data);p.start();
    frame.contentWindow.postMessage({t:"tproxy-init",v:1},"https://proxy.localhost",[m.port2]);});
    window.send=v=>p.postMessage(Array.isArray(v)?new Uint8Array(v).buffer:v);
    frame.src=%q;
    </script>`, "https://"+cfg.PublicHostname+"/?bridge="+cap)
			}))
			defer parent.Close()
			pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "node", "bridge_assets/carrier.live-browser.cjs", mode, port, cap, base64.StdEncoding.EncodeToString(pin[:]), parent.URL)
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("real browser fixture failed: %v\n%s", e, out)
			} else {
				t.Logf("%s", out)
			}
		})
	}
}
