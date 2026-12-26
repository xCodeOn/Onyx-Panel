package migrate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const caddyArchiveSHA256 = "527fbf917c39189a1e3b31d34fa955601680b2d5c8055d2a87b8b9588dec7bb9"
const caddyArchiveSHA512 = "8220d1f013b6f27510247b2360c9e0ca9f018feebd82515f07635318b34ff9777ccc8fd0b6e6f2486ce3a33fe389fbb7db12d05baa474f4587509fb4f5ebf1c9"

// Optional actual parser qualification against the exact artifact pinned at
// Onyx frozen 47c476d093623ec70ab6494b3dd66ceacb708399, assets/SHA256SUMS.
// The archive and extracted core remain QA-only, never part of source ZIP.
func TestPinnedCaddyBootstrapFixture(t *testing.T) {
	archive := os.Getenv("ONYX_CADDY_PINNED_ARCHIVE")
	if archive == "" {
		t.Skip("set ONYX_CADDY_PINNED_ARCHIVE to independently obtained baseline archive")
	}
	for _, p := range []string{"/usr/bin/unshare", "/usr/bin/bwrap"} {
		if _, e := os.Stat(p); e != nil {
			t.Skip("isolated network/mount namespace unavailable")
		}
	}
	b, _, e := read(archive, 32<<20)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(b)
	sum512 := sha512.Sum512(b)
	if hex.EncodeToString(sum[:]) != caddyArchiveSHA256 || hex.EncodeToString(sum512[:]) != caddyArchiveSHA512 {
		t.Fatal("Caddy archive does not match frozen baseline pins")
	}
	gz, e := gzip.NewReader(bytes.NewReader(b))
	if e != nil {
		t.Fatal(e)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var binary []byte
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if h.Name != "caddy" {
			continue
		}
		if binary != nil || h.Typeflag != tar.TypeReg || h.Size < 1 || h.Size > 64<<20 {
			t.Fatal("unexpected Caddy archive member")
		}
		binary, e = io.ReadAll(io.LimitReader(tr, h.Size+1))
		if e != nil || int64(len(binary)) != h.Size {
			t.Fatal("truncated Caddy binary")
		}
	}
	if len(binary) == 0 {
		t.Fatal("Caddy binary missing from archive")
	}
	root := t.TempDir()
	if e = os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	p, e := RenderBootstrapFixture(root, bootstrapInput())
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := p.Artifact("/etc/caddy/Caddyfile"); !ok {
		t.Fatal("bootstrap config missing")
	}
	if e = os.WriteFile(filepath.Join(root, "caddy"), binary, 0700); e != nil {
		t.Fatal(e)
	}
	for _, dir := range []string{"caddy-home", "caddy-data", "caddy-config"} {
		if e = os.Mkdir(filepath.Join(root, dir), 0700); e != nil {
			t.Fatal(e)
		}
	}
	// Empty network namespace; host mount read-only; state/home and /run
	// private. The process receives no proxy, token or inherited environment.
	// 'adapt --validate' and 'validate' provision/check but never start Caddy.
	run := func(args ...string) ([]byte, []byte, error) {
		prefix := []string{"--user", "--map-root-user", "--net", "--", "/usr/bin/bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--tmpfs", "/run", "--tmpfs", "/var", "--dir", "/var/lib", "--symlink", "/tmp", "/var/tmp", "--bind", root, "/tmp", "--chdir", "/tmp", "--", "/tmp/caddy"}
		cmd := exec.Command("/usr/bin/unshare", append(prefix, args...)...)
		cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "HOME=/tmp/caddy-home", "XDG_DATA_HOME=/tmp/caddy-data", "XDG_CONFIG_HOME=/tmp/caddy-config", "TMPDIR=/tmp"}
		var stderr strings.Builder
		cmd.Stderr = &stderr
		stdout, e := cmd.Output()
		return stdout, []byte(stderr.String()), e
	}
	version, _, e := run("version")
	if e != nil || !strings.HasPrefix(string(version), "v2.11.4 ") {
		t.Fatalf("isolated pinned Caddy version check: %v %s", e, version)
	}
	adapted, stderr, e := run("adapt", "--config", "/tmp/etc/caddy/Caddyfile", "--adapter", "caddyfile", "--pretty", "--validate")
	if e != nil {
		t.Fatalf("pinned Caddy adapt --validate failed: %v\n%s", e, stderr)
	}
	var config map[string]any
	if e = json.Unmarshal(adapted, &config); e != nil {
		t.Fatal("Caddy returned invalid adapted JSON")
	}
	admin, ok := config["admin"].(map[string]any)
	if !ok || admin["disabled"] != true {
		t.Fatal("Caddy admin API not disabled")
	}
	for _, v := range []string{"127.0.0.1:8090", "127.0.0.1:8080", "127.0.0.1:10000", "sandbox allow-scripts", "h2c", "response_header_timeout", "read_header_timeout", "Strict-Transport-Security"} {
		if !strings.Contains(string(adapted), v) {
			t.Fatal("adapted config lost expected route/header/transport:", v)
		}
	}
	assertAdaptedBridgeCaddyRoute(t, config)
	stdout, stderr, e := run("validate", "--config", "/tmp/etc/caddy/Caddyfile", "--adapter", "caddyfile")
	if e != nil {
		t.Fatalf("pinned Caddy validate failed: %v\n%s\n%s", e, stderr, stdout)
	}
	if !strings.Contains(string(stdout)+string(stderr), "Valid configuration") {
		t.Fatal("Caddy validation did not report valid configuration")
	}
	t.Logf("Pinned Caddy %s; adapt --validate and validate PASS (isolated network; no start)", strings.TrimSpace(string(version)))
}
