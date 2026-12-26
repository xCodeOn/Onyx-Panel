package migrate

// Opt-in disconnected QEMU fixture only. Exercises actual guest systemd,
// first-party relay binaries and opaque loopback transit; never references the
// unlicensed historical executable, actual Onyx unit, public network or host.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const switchGuestHost = "relay-switch.fixture.test"

var switchGuestSecret = bytes.Repeat([]byte{0x42}, 16)
var switchBootstrapRE = regexp.MustCompile(`bootstrap\s*=\s*["']([A-Za-z0-9_-]{43})["']`)

type guestRelaySwitchRunner struct {
	root, unit, pub, admin string
	failAfterDigest        string
	proven                 []string
	pids                   []int
}

func (r *guestRelaySwitchRunner) systemctl(ctx context.Context, args ...string) ([]byte, error) {
	return guestCmd(ctx, "/usr/bin/systemctl", append([]string{"--no-pager", "--no-ask-password"}, args...)...)
}
func (r *guestRelaySwitchRunner) ValidateCandidate(ctx context.Context, path, digest string) error {
	b, e := os.ReadFile(path)
	if e != nil || hash(b) != digest {
		return errors.New("candidate fixture digest mismatch")
	}
	out, e := guestCmd(ctx, path, "-check", "-config", filepath.Join(r.root, "etc/tproxy-server/config.json"), "-profiles-file", filepath.Join(r.root, "etc/tproxy-server/profiles.json"))
	if e != nil || strings.TrimSpace(string(out)) != "Configuration OK" {
		return fmt.Errorf("real candidate -check refused: %v", e)
	}
	return nil
}
func (r *guestRelaySwitchRunner) StopRelay(ctx context.Context) error {
	_, e := r.systemctl(ctx, "stop", r.unit)
	return e
}
func (r *guestRelaySwitchRunner) StartRelay(ctx context.Context) error {
	_, e := r.systemctl(ctx, "start", r.unit)
	return e
}
func (r *guestRelaySwitchRunner) pid(ctx context.Context, digest string) (int, error) {
	b, e := r.systemctl(ctx, "show", "--property=ActiveState", "--property=MainPID", r.unit)
	if e != nil {
		return 0, e
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			values[k] = v
		}
	}
	pid, e := strconv.Atoi(values["MainPID"])
	if e != nil || pid <= 0 || values["ActiveState"] != "active" {
		return 0, errors.New("relay service not active")
	}
	d, e := runningDigest(pid)
	if e != nil || d != digest {
		return 0, errors.New("relay process executable digest mismatch")
	}
	return pid, nil
}
func relaySwitchFrame(kind byte, id int, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = kind
	b[1] = byte(id >> 16)
	b[2] = byte(id >> 8)
	b[3] = byte(id)
	binary.BigEndian.PutUint32(b[4:8], uint32(len(payload)))
	copy(b[8:], payload)
	return b
}
func guestSwitchHTTP(ctx context.Context, client *http.Client, addr, method, path, token string, body []byte, headers map[string]string) (int, http.Header, []byte, error) {
	req, e := http.NewRequestWithContext(ctx, method, "http://"+addr+path, bytes.NewReader(body))
	if e != nil {
		return 0, nil, nil, e
	}
	req.Host = switchGuestHost
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, e := client.Do(req)
	if e != nil {
		return 0, nil, nil, e
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, resp.Header, b, e
}
func guestRelayTransit(ctx context.Context, client *http.Client, addr string) error {
	mac := hmac.New(sha256.New, switchGuestSecret)
	mac.Write([]byte("tdesktop-web-proxy-bridge-v1\n" + switchGuestHost))
	capability := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	code, _, b, e := guestSwitchHTTP(ctx, client, addr, "GET", "/?bridge="+capability, "", nil, nil)
	match := switchBootstrapRE.FindSubmatch(b)
	if e != nil || code != 200 || len(match) != 2 {
		return errors.New("fixture relay bootstrap failed")
	}
	code, h, b, e := guestSwitchHTTP(ctx, client, addr, "POST", "/api/v1/session", string(match[1]), relaySwitchFrame(0x10, 0, []byte{1}), nil)
	token := h.Get("X-Session-Token")
	if e != nil || code != 200 || len(token) != 43 || !bytes.Equal(b, relaySwitchFrame(0x11, 0, nil)) || h.Get("X-Carrier-Mode") != "https" {
		return errors.New("fixture relay session failed")
	}
	defer guestSwitchHTTP(context.Background(), client, addr, "DELETE", "/api/v1/session", token, nil, nil)
	payload := []byte("onyx-relay-switch-real-echo")
	upload := append(relaySwitchFrame(1, 1, nil), relaySwitchFrame(2, 1, payload)...)
	code, h, _, e = guestSwitchHTTP(ctx, client, addr, "POST", "/api/v1/up", token, upload, map[string]string{"X-Up-Seq": "1"})
	if e != nil || code != 204 || h.Get("X-Up-Ack") != "1" {
		return errors.New("fixture relay upload failed")
	}
	cursor := "0"
	var received []byte
	for len(received) < len(payload) {
		code, h, b, e = guestSwitchHTTP(ctx, client, addr, "POST", "/api/v1/down", token, nil, map[string]string{"X-Down-Cursor": cursor})
		if e != nil || code != 200 && code != 204 {
			return errors.New("fixture relay downlink failed")
		}
		if code == 204 {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		next := h.Get("X-Down-Cursor")
		if next == "" || next == cursor {
			return errors.New("fixture relay invalid cursor")
		}
		cursor = next
		for len(b) > 0 {
			if len(b) < 8 {
				return errors.New("fixture relay truncated frame")
			}
			n := int(binary.BigEndian.Uint32(b[4:8]))
			if n > len(b)-8 {
				return errors.New("fixture relay invalid frame size")
			}
			if b[0] == 2 {
				if b[1] != 0 || b[2] != 0 || b[3] != 1 {
					return errors.New("fixture relay stream identity mismatch")
				}
				received = append(received, b[8:8+n]...)
			}
			b = b[8+n:]
		}
	}
	if !bytes.Equal(received, payload) {
		return errors.New("fixture relay echo differs")
	}
	return nil
}
func (r *guestRelaySwitchRunner) ConfirmRelayHealth(ctx context.Context, digest string) error {
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, DisableKeepAlives: true, DisableCompression: true}, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	for {
		pid, e := r.pid(ctx, digest)
		if e == nil {
			code, _, b, err := guestSwitchHTTP(ctx, client, r.admin, "GET", "/readyz", "", nil, nil)
			if err == nil && code == 200 && string(b) == "ok\n" {
				if e = guestRelayTransit(ctx, client, r.pub); e != nil {
					return e
				}
				if after, e := r.pid(ctx, digest); e != nil || after != pid {
					return errors.New("relay PID changed during traffic proof")
				}
				r.proven = append(r.proven, digest)
				r.pids = append(r.pids, pid)
				if r.failAfterDigest == digest {
					return errors.New("intentional candidate fault after actual traffic health")
				}
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("relay systemd startup/readiness identity timeout")
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func guestSwitchListener(t *testing.T) net.Listener {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	return l
}
func guestSwitchFreeAddr(t *testing.T) string {
	l := guestSwitchListener(t)
	a := l.Addr().String()
	l.Close()
	return a
}

// Explicit chmod ensures fixture reproduces intended file metadata under
// the guest runner's deliberately private umask 077. No check is weakened.
func putGuestRelayFile(t *testing.T, root, rel, body string, mode os.FileMode) {
	t.Helper()
	putDiscovery(t, root, rel, body, mode)
	if e := os.Chmod(filepath.Join(root, rel), mode); e != nil {
		t.Fatal(e)
	}
}

func TestGuestSystemdNativeRelaySwitch(t *testing.T) {
	if os.Getenv("ONYX_GUEST_NATIVE_RELAY_SWITCH") != "1" {
		t.Skip("requires explicit native relay switch guest test")
	}
	requireDisposableGuest(t)
	oldPath := guestEnvPath(t, "ONYX_GUEST_OLD_NATIVE_RELAY")
	newPath := guestEnvPath(t, "ONYX_GUEST_NEW_NATIVE_RELAY")
	old, e := os.ReadFile(oldPath)
	if e != nil {
		t.Fatal(e)
	}
	new, e := os.ReadFile(newPath)
	if e != nil {
		t.Fatal(e)
	}
	if hash(old) == hash(new) || hash(old) == LegacyWebRelaySHA256 || hash(new) == LegacyWebRelaySHA256 {
		t.Fatal("two distinct first-party relay build digests required")
	}
	// Verify both ELF identities against the original native command contract.
	for _, image := range [][]byte{old, new} {
		d := t.TempDir()
		putGuestRelayFile(t, d, WebRelayArtifactPath, string(image), 0755)
		a := update.Artifact{Path: WebRelayArtifactPath, Size: int64(len(image)), Mode: 0755, SHA256: hash(image)}
		if _, e = verifyNativeWebRelayArtifact(context.Background(), update.DirectoryFetcher{Directory: d}, a); e != nil {
			t.Fatal(e)
		}
	}
	backend := guestSwitchListener(t)
	defer backend.Close()
	go func() {
		for {
			c, e := backend.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	for i, scenario := range []string{"commit", "rollback"} {
		t.Run(scenario, func(t *testing.T) {
			root, work := t.TempDir(), t.TempDir()
			if e = os.Chmod(root, 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.Chmod(work, 0700); e != nil {
				t.Fatal(e)
			}
			putGuestRelayFile(t, root, relaySwitchFixtureMarker, relaySwitchFixtureMarkerContents, 0600)
			putGuestRelayFile(t, root, strings.TrimPrefix(WebRelayInstallPath, "/"), string(old), 0755)
			pub, admin := guestSwitchFreeAddr(t), guestSwitchFreeAddr(t)
			for admin == pub {
				admin = guestSwitchFreeAddr(t)
			}
			cfg, _ := json.Marshal(map[string]string{"public_hostname": switchGuestHost, "listen": pub, "admin_listen": admin, "public_dir": filepath.Join(root, "srv/tproxy-site"), "profiles_file": filepath.Join(root, "etc/tproxy-server/profiles.json")})
			profiles, _ := json.Marshal(map[string]any{"profiles": []map[string]string{{"name": "default", "secret": hex.EncodeToString(switchGuestSecret), "backend": backend.Addr().String(), "carrier_mode": "https"}}})
			putGuestRelayFile(t, root, "etc/tproxy-server/config.json", string(cfg), 0640)
			putGuestRelayFile(t, root, "etc/tproxy-server/profiles.json", string(profiles), 0400)
			putGuestRelayFile(t, root, "etc/caddy/Caddyfile", "inert Caddy fixture, must stay unchanged", 0644)
			putGuestRelayFile(t, root, "srv/tproxy-site/index.html", "operator fixture", 0644)
			unit := fmt.Sprintf("onyx-qa-native-relay-switch-%d-%d.service", os.Getpid(), i)
			unitPath := filepath.Join("/run/systemd/system", unit)
			if _, e = os.Lstat(unitPath); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("guest unit already exists")
			}
			content := fmt.Sprintf("[Unit]\nDescription=Disposable native relay switch fixture\n[Service]\nType=simple\nExecStart=%s -config %s -profiles-file %s\nRestart=no\nNoNewPrivileges=true\nProtectSystem=strict\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n", filepath.Join(root, strings.TrimPrefix(WebRelayInstallPath, "/")), filepath.Join(root, "etc/tproxy-server/config.json"), filepath.Join(root, "etc/tproxy-server/profiles.json"))
			putGuestRelayFile(t, root, "etc/systemd/system/tproxy-server.service", content, 0644)
			if e = os.WriteFile(unitPath, []byte(content), 0644); e != nil {
				t.Fatal(e)
			}
			if e = os.Chmod(unitPath, 0644); e != nil {
				t.Fatal(e)
			}
			r := &guestRelaySwitchRunner{root: root, unit: unit, pub: pub, admin: admin}
			t.Cleanup(func() {
				ctx, c := context.WithTimeout(context.Background(), 20*time.Second)
				defer c()
				r.StopRelay(ctx)
				os.Remove(unitPath)
				r.systemctl(ctx, "daemon-reload")
			})
			ctx, c := context.WithTimeout(context.Background(), 90*time.Second)
			defer c()
			if _, e = r.systemctl(ctx, "daemon-reload"); e != nil {
				t.Fatal(e)
			}
			if e = r.StartRelay(ctx); e != nil {
				t.Fatal(e)
			}
			if scenario == "rollback" {
				r.failAfterDigest = hash(new)
			}
			s := relaySwitchFixture{root, work, r}
			p := filepath.Join(root, strings.TrimPrefix(WebRelayInstallPath, "/"))
			meta, metaErr := relayFixtureMetadata(p, WebRelayInstallPath)
			t.Logf("explicit fixture executable metadata mode=%04o uid=%d gid=%d old_digest_match=%v", meta.Mode, meta.UID, meta.GID, meta.SHA256 == hash(old))
			if metaErr != nil {
				t.Fatal(metaErr)
			}
			result := s.apply(ctx, hash(old), hash(new), new)
			j, e := s.load()
			if e != nil {
				t.Fatalf("switch apply stopped before journal: %v; journal: %v", result, e)
			}
			expected := hash(new)
			phase := "committed"
			count := 2
			if scenario == "rollback" {
				expected = hash(old)
				phase = "rolledback"
				count = 3
			}
			if (result == nil) != (scenario == "commit") || j.Phase != phase || len(r.proven) != count || r.proven[0] != hash(old) || r.proven[1] != hash(new) || r.proven[count-1] != expected {
				t.Fatalf("guest relay %s terminal or actual traffic proof differs: %v %s %d", scenario, result, j.Phase, len(r.proven))
			}
			for k := 1; k < len(r.pids); k++ {
				if r.pids[k-1] == r.pids[k] {
					t.Fatal("relay process did not switch")
				}
			}
			if e = s.checkExecutable(expected); e != nil {
				t.Fatal(e)
			}
			if e = s.checkProtected(j); e != nil {
				t.Fatal(e)
			}
			backup, e := s.readOld(j)
			if e != nil || !bytes.Equal(backup, old) {
				t.Fatal("actual original executable backup differs")
			}
			t.Logf("real systemd native relay %s PASS: %d authenticated TCP echo health proofs, distinct PIDs, 5 protected files unchanged, old exact backup verified", scenario, count)
		})
	}
}
