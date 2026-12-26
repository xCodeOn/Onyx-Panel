package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
)

type oisdRT func(*http.Request) (*http.Response, error)

func (f oisdRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func oisdFixture() string {
	var b strings.Builder
	for i := 0; i < 3500; i++ {
		fmt.Fprintf(&b, "||tracker-long-name-%06d.example.org^\n", i)
	}
	b.WriteString("@@||tracker-long-name-000001.example.org^\n# fixture\n")
	return b.String()
}
func oisdResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Header: make(http.Header)}
}
func TestOISDBlocklistSource(t *testing.T) {
	raw := oisdFixture()
	now := time.Unix(1700000000, 0)
	calls := 0
	s := OISDBlocklistSource{Clock: func() time.Time { return now }, Transport: oisdRT(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != securitypolicy.ListURL || req.Header.Get("Accept-Encoding") != "identity" {
			t.Fatal("unexpected OISD source")
		}
		return oisdResponse(200, raw), nil
	})}
	r, e := s.Fetch(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256([]byte(raw))
	if len(r.List.Deny) != 3500 || len(r.List.Allow) != 1 || string(r.Raw) != raw || r.SHA256 != hex.EncodeToString(sum[:]) || !r.FetchedAt.Equal(now) || calls != 1 {
		t.Fatal("candidate receipt mismatch")
	}
	for _, bad := range []string{"||ads.example.org^", strings.Repeat("html not a blocklist\n", 6000), strings.Repeat("||ads.example.org^\n", 6000)} {
		s.Transport = oisdRT(func(*http.Request) (*http.Response, error) { return oisdResponse(200, bad), nil })
		if _, e = s.FetchBlocklist(context.Background()); e == nil {
			t.Fatal("bad candidate accepted")
		}
	}
	s.Transport = oisdRT(func(*http.Request) (*http.Response, error) {
		r := oisdResponse(200, raw)
		r.ContentLength = MaxOISDBytes + 1
		return r, nil
	})
	if _, e = s.FetchBlocklist(context.Background()); e == nil {
		t.Fatal("oversized candidate accepted")
	}
	redirects := 0
	s.Transport = oisdRT(func(*http.Request) (*http.Response, error) {
		redirects++
		r := oisdResponse(302, "")
		r.Header.Set("Location", "https://evil.example/")
		return r, nil
	})
	if _, e = s.FetchBlocklist(context.Background()); e == nil || redirects != 1 {
		t.Fatal("redirect escaped allowlist")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Transport = oisdRT(func(*http.Request) (*http.Response, error) { return oisdResponse(200, raw), nil })
	if _, e = s.FetchBlocklist(ctx); e == nil {
		t.Fatal("canceled fetch accepted")
	}
}

type unboundFixture struct {
	ops                      []UnboundOperation
	failReload, failValidate bool
	active                   bool
	fragment                 string
}

func (f *unboundFixture) RunUnbound(_ context.Context, c UnboundCommand) (bool, error) {
	f.ops = append(f.ops, c.Operation)
	switch c.Operation {
	case UnboundValidateFragment:
		st, e := os.Stat(c.Fragment)
		if e != nil || st.Mode().Perm() != 0600 {
			return false, errors.New("bad staging perms")
		}
		raw, e := os.ReadFile(c.Fragment)
		if e != nil {
			return false, e
		}
		if _, e = ValidateAdblockFragment(raw); e != nil {
			return false, e
		}
		f.fragment = c.Fragment
		return true, nil
	case UnboundValidateInstalled:
		return !f.failValidate, nil
	case UnboundReload:
		if f.failReload {
			return false, nil
		}
		f.active = true
		return true, nil
	case UnboundRestart:
		f.active = true
		return true, nil
	case UnboundIsActive:
		return f.active, nil
	default:
		return false, errors.New("invalid op")
	}
}
func TestUnboundRuntimeValidateReloadProbe(t *testing.T) {
	conf, e := securitypolicy.RenderConf([]string{"ads.example.org"}, []string{"allowed.example.org"}, []string{"10.0.0.1"})
	if e != nil {
		t.Fatal(e)
	}
	f := &unboundFixture{active: true, failReload: true}
	probes := []string{}
	runtime := UnboundRuntime{Commands: f, TempDir: t.TempDir(), Probe: func(_ context.Context, domain string, code int) error {
		probes = append(probes, fmt.Sprintf("%s:%d", domain, code))
		return nil
	}, Interval: time.Millisecond, ReadyTimeout: 5 * time.Millisecond}
	if e = runtime.ValidateCandidate(context.Background(), []byte(conf)); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(f.fragment); !os.IsNotExist(e) {
		t.Fatal("candidate file retained")
	}
	if _, e = ValidateAdblockFragment([]byte(conf + "include: \"/etc/shadow\"\n")); e == nil {
		t.Fatal("include accepted")
	}
	if _, e = ValidateAdblockFragment([]byte(strings.ReplaceAll(conf, "/30 allow", "/0 allow"))); e == nil {
		t.Fatal("arbitrary gateway scope accepted")
	}
	if e = runtime.Reload(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e = runtime.VerifyBlocked(context.Background(), []byte(conf)); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(strings.Join(probes, ","), "ads.example.org.:3") {
		t.Fatal("blocked DNS proof missing")
	}
	expected := []UnboundOperation{UnboundValidateFragment, UnboundValidateInstalled, UnboundReload, UnboundValidateInstalled, UnboundRestart, UnboundIsActive}
	if fmt.Sprint(f.ops) != fmt.Sprint(expected) {
		t.Fatal(f.ops, expected)
	}
	f.failValidate = true
	before := len(f.ops)
	if e = runtime.Reload(context.Background()); e == nil || len(f.ops) != before+1 {
		t.Fatal("invalid configuration reached reload")
	}
	if _, e = NewRuntimeUnbound(t.TempDir(), false); e == nil {
		t.Fatal("host authorization not required")
	}
}
func TestDNSProbePacketValidation(t *testing.T) {
	q, id, e := makeDNSProbe("ads.example.org.")
	if e != nil {
		t.Fatal(e)
	}
	reply := append([]byte{}, q...)
	reply[2] = 0x81
	reply[3] = 0x83
	if e = validateDNSProbe(reply, q, id, 3); e != nil {
		t.Fatal(e)
	}
	if e = validateDNSProbe(reply, q, id, 0); e == nil {
		t.Fatal("wrong policy accepted")
	}
	reply[0] ^= 1
	if e = validateDNSProbe(reply, q, id, 3); e == nil {
		t.Fatal("wrong transaction accepted")
	}
	if _, _, e = makeDNSProbe("evil\n.example.org"); e == nil {
		t.Fatal("invalid DNS probe name accepted")
	}
}

func TestBlocklistDNSRejectsPrivateAnswersBeforeDial(t *testing.T) {
	source := OISDBlocklistSource{Resolve: func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("127.0.0.1")}, nil
	}}
	tr := source.transport()
	defer tr.CloseIdleConnections()
	if conn, e := tr.DialContext(context.Background(), "tcp", "small.oisd.nl:443"); e == nil {
		conn.Close()
		t.Fatal("mixed DNS answer accepted")
	}
	if conn, e := tr.DialContext(context.Background(), "tcp", "other.example:443"); e == nil {
		conn.Close()
		t.Fatal("arbitrary host accepted")
	}
}
