// Package contract contains a frozen read-only migration baseline and HTTP guard
// probes. Passing an auth guard DOES NOT establish implementation parity: a
// generic middleware could deny an entirely unimplemented protected route.
package contract

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

//go:embed baseline-manifest.json
var baseline []byte

type Route struct {
	Method          string `json:"method"`
	Path            string `json:"path"`
	Kind            string `json:"kind"`
	Guard           string `json:"guard"`
	ObserverAllowed bool   `json:"observer_allowed"`
	Source          string `json:"source"`
	Line            int    `json:"line"`
}

type Manifest struct {
	Baseline struct {
		Version   string `json:"version"`
		GitCommit string `json:"git_commit"`
	} `json:"baseline"`
	Routes       []Route  `json:"routes"`
	ObserverGET  []string `json:"observer_get_suffixes"`
	ObserverPOST []string `json:"observer_post_suffixes"`
	Workers      []string `json:"workers"`
}

func Load() (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(baseline, &m); err != nil {
		return Manifest{}, err
	}
	seen := make(map[string]bool, len(m.Routes))
	for _, r := range m.Routes {
		if r.Method != "GET" && r.Method != "POST" {
			return Manifest{}, fmt.Errorf("unknown method %q", r.Method)
		}
		key := r.Method + " " + r.Path
		if seen[key] {
			return Manifest{}, fmt.Errorf("duplicate route %s", key)
		}
		seen[key] = true
	}
	return m, nil
}

// Missing reports route keys absent from the implementation-declared inventory.
// It deliberately does not infer migration parity from file names or HTTP 200.
func Missing(m Manifest, declared map[string]bool) []string {
	missing := []string{}
	for _, r := range m.Routes {
		k := r.Method + " " + r.Path
		if !declared[k] {
			missing = append(missing, k)
		}
	}
	sort.Strings(missing)
	return missing
}

type GuardResult struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	Guard    string `json:"guard"`
	Expected int    `json:"expected"`
	Actual   int    `json:"actual"`
	Passed   bool   `json:"passed"`
	Error    string `json:"error,omitempty"`
}

// GuardProbes checks no-session/no-bearer denial on an isolated loopback Go
// server. It never follows redirects and doesn't send auth credentials or any
// valid mutation body. Only loopback literal IPs are accepted, not public hosts
// or arbitrary DNS names. Do not run even this probe against a production VPS.
func GuardProbes(ctx context.Context, origin, panel string, m Manifest) ([]GuardResult, error) {
	base, err := url.Parse(origin)
	if err != nil || base.User != nil || base.Hostname() == "" || base.RawQuery != "" || base.Fragment != "" || base.Path != "" && base.Path != "/" || base.Scheme != "http" && base.Scheme != "https" {
		return nil, fmt.Errorf("invalid local origin")
	}
	ip := net.ParseIP(base.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("loopback IP required")
	}
	if !strings.HasPrefix(panel, "/") || strings.ContainsAny(panel, "?#{}") || strings.HasSuffix(panel, "/") {
		return nil, fmt.Errorf("panel prefix must be /name")
	}
	client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	results := []GuardResult{}
	for _, route := range m.Routes {
		wanted := 0
		switch route.Guard {
		case "session", "session_admin_csrf", "external_bearer", "node_bearer":
			wanted = 401
		case "session_oauth_state_no_explicit_role_check":
			wanted = 303
		default:
			continue
		}
		path := strings.NewReplacer("{panel}", panel, "{uid}", "0000000000000000").Replace(route.Path)
		req, err := http.NewRequestWithContext(ctx, route.Method, strings.TrimSuffix(origin, "/")+path, nil)
		res := GuardResult{Method: route.Method, Path: route.Path, Guard: route.Guard, Expected: wanted}
		if err != nil {
			res.Error = err.Error()
			results = append(results, res)
			continue
		}
		req.Header.Set("Sec-Fetch-Dest", "empty")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("X-Onyx-Async", "1")
		resp, err := client.Do(req)
		if err != nil {
			res.Error = err.Error()
			results = append(results, res)
			continue
		}
		// Bound drain to avoid unexpectedly reading a streaming unauthenticated route.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 65536))
		resp.Body.Close()
		res.Actual = resp.StatusCode
		res.Passed = res.Actual == wanted
		results = append(results, res)
	}
	return results, nil
}
