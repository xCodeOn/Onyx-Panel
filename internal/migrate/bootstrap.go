package migrate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

const (
	NativePanelBinary       = "/opt/onyx-next/current/bin/onyx-panel"
	NativeUpdaterBinary     = "/opt/onyx-next/current/bin/onyx-updater"
	NativeUpdateUnitName    = "onyx-panel-web-update.service"
	NativeComponentUnitName = "onyx-panel-component-update.service"
	NativeUpdateJobPath     = "/var/lib/onyx-panel-update/native-job.json"
	NativeUpdateReceiptPath = "/var/lib/onyx-panel-update/native-receipt.json"
	UpdatePackagesPath      = "/var/lib/onyx-panel-update/packages"
	ReleasePublicKeyPath    = "/etc/onyx-panel/release.pub"
	QualificationKeyPath    = "/etc/onyx-panel/qualification.pub"
	TUICBridgeKeyPath       = "/etc/onyx-panel/tuic-bridge.key"
	TUICBridgePortPath      = "/etc/onyx-panel/tuic-bridge.port"
	OpenFluxDigestPath      = "/etc/onyx-panel/openflux-core.sha256"
	TUICCorePath            = "/opt/onyx-next/cores/sing-box"
	TUICDigestPath          = "/etc/onyx-panel/tuic-core.sha256"
)

type BootstrapInput struct {
	Domain, Email, MTProtoHost, PanelPath, XrayPath string
	AdminName, AdminHash, PrimarySecret             string
	SessionKey, TUICBridgeKey                       []byte
	ReleasePublicKey, QualificationPublicKey        ed25519.PublicKey
	TUICCoreSHA256                                  string // separately approved stats-enabled core digest
	XrayCoreSHA256                                  string // exact binary digest from verified pinned Xray archive member
}
type BootstrapDirectory struct {
	Path  string `json:"path"`
	Mode  uint32 `json:"mode"`
	Owner string `json:"owner"`
	Group string `json:"group"`
}
type BootstrapArtifact struct {
	Path      string `json:"path"`
	Mode      uint32 `json:"mode"`
	Owner     string `json:"owner"`
	Group     string `json:"group"`
	Sensitive bool   `json:"sensitive"`
	Content   []byte `json:"-"` // never in a public plan or offline release
}
type BootstrapAccount struct {
	Name       string `json:"name"`
	Group      string `json:"group"`
	Home       string `json:"home"`
	Shell      string `json:"shell"`
	System     bool   `json:"system"`
	CreateHome bool   `json:"create_home"`
	Policy     string `json:"policy"`
}
type BootstrapService struct {
	Name        string `json:"name"`
	StartPolicy string `json:"start_policy"`
}
type BootstrapPlan struct {
	ProductionAllowed bool                 `json:"production_allowed"`
	Directories       []BootstrapDirectory `json:"directories"`
	Artifacts         []BootstrapArtifact  `json:"artifacts"`
	Accounts          []BootstrapAccount   `json:"accounts"`
	CoreAssets        []CoreAsset          `json:"core_assets"`
	Services          []BootstrapService   `json:"services"`
	Blockers          []string             `json:"blockers"`
}

var freshPanelRE = regexp.MustCompile(`^/panel-[a-f0-9]{32}$`)
var emailRE = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,128}@[A-Za-z0-9.-]{1,200}\.[A-Za-z]{2,63}$`)
var adminRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
var primaryRE = regexp.MustCompile(`^(?:[a-f0-9]{32}|dd[a-f0-9]{32})$`)

func domainValid(v string) bool {
	if len(v) > 253 || !strings.Contains(v, ".") || !safeDomain.MatchString(v) {
		return false
	}
	for _, l := range strings.Split(v, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
	}
	return true
}
func nonZero(b []byte, n int) bool { return len(b) == n && !bytes.Equal(b, make([]byte, n)) }
func validBootstrap(i BootstrapInput) error {
	if !domainValid(i.Domain) || !emailRE.MatchString(i.Email) {
		return errors.New("invalid domain or ACME address")
	}
	addr, e := netip.ParseAddr(i.MTProtoHost)
	if !domainValid(i.MTProtoHost) && !(e == nil && addr.Is4()) {
		return errors.New("invalid MTProto public endpoint")
	}
	if !freshPanelRE.MatchString(i.PanelPath) {
		return errors.New("invalid new private panel path")
	}
	if x, e := protocols.ValidateXrayPath(i.XrayPath); e != nil || x != i.XrayPath {
		return errors.New("invalid VLESS route")
	}
	h, e := base64.StdEncoding.Strict().DecodeString(i.AdminHash)
	if !adminRE.MatchString(i.AdminName) || e != nil || !nonZero(h, 48) {
		return errors.New("explicit valid administrator hash required")
	}
	primary := i.PrimarySecret
	if len(primary) == 34 {
		primary = primary[2:]
	}
	if !primaryRE.MatchString(i.PrimarySecret) || strings.Trim(primary, "0") == "" {
		return errors.New("explicit valid MTProto secret required")
	}
	if !nonZero(i.SessionKey, 32) || !nonZero(i.TUICBridgeKey, 32) || bytes.Equal(i.SessionKey, i.TUICBridgeKey) {
		return errors.New("independent installation session/bridge keys required")
	}
	if !nonZero(i.ReleasePublicKey, 32) || !nonZero(i.QualificationPublicKey, 32) || bytes.Equal(i.ReleasePublicKey, i.QualificationPublicKey) {
		return errors.New("independent trusted release and qualification keys required")
	}
	if !hashValid(i.TUICCoreSHA256) || strings.ToLower(i.TUICCoreSHA256) != i.TUICCoreSHA256 || strings.Trim(i.TUICCoreSHA256, "0") == "" {
		return errors.New("approved stats-enabled TUIC core digest required")
	}
	if i.XrayCoreSHA256 != XrayVerifiedBaselineBinarySHA256 {
		return errors.New("independently verified Xray binary digest required")
	}
	return nil
}

// NativeUpdateUnitContent is the exact bootstrap-owned on-demand signed updater.
func NativeUpdateUnitContent() string {
	return unitService("Onyx Panel signed offline update", "network-online.target", "network-online.target", fmt.Sprintf(`Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=%s run-job --prefix /
TimeoutStartSec=infinity
NoNewPrivileges=true
PrivateTmp=true
`, NativeUpdaterBinary), false)
}

func NativeComponentUnitContent() string {
	return unitService("Onyx Panel signed component update", "network-online.target", "network-online.target", fmt.Sprintf(`Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=%s run-component-job --prefix /
TimeoutStartSec=infinity
NoNewPrivileges=true
PrivateTmp=true
`, NativeUpdaterBinary), false)
}

// NativeTUICUnitContent is the exact dormant separate core unit used by fresh and no-active-TUIC migration.
func NativeTUICUnitContent() string {
	return unitService("Onyx TUIC v5 separate engine", "network-online.target caddy.service onyx-panel-xray.service", "network-online.target", `Type=simple
User=xray
Group=xray
ExecStart=/opt/onyx-next/cores/sing-box run -c /etc/onyx-panel-tuic/config.json
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/onyx-panel-tuic
`, true)
}

func unitService(desc, after, wants, body string, install bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Unit]\nDescription=%s\n", desc)
	if after != "" {
		fmt.Fprintf(&b, "After=%s\n", after)
	}
	if wants != "" {
		fmt.Fprintf(&b, "Wants=%s\n", wants)
	}
	if strings.Contains(after, "onyx-panel-firewall.service") {
		b.WriteString("Requires=onyx-panel-firewall.service\n")
	}
	if strings.Contains(after, "tproxy-firewall.service") {
		b.WriteString("Requires=tproxy-firewall.service\n")
	}
	b.WriteString("\n[Service]\n")
	b.WriteString(body)
	if !strings.HasSuffix(body, "\n") {
		b.WriteByte('\n')
	}
	if install {
		b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	}
	return b.String()
}
func freshCaddy(i BootstrapInput) string {
	// The native relay authenticates bridge capabilities. Only the exact root
	// bridge request can need its nonce-bearing CSP; all other public content
	// keeps the opaque public-site sandbox at the reverse proxy as defense in depth.
	return fmt.Sprintf(`{
	email %s
	admin off
	servers {
		protocols h1 h2
		timeouts {
			read_header 10s
			read_body 60s
		}
	}
}
%s {
	encode zstd gzip
	header Strict-Transport-Security "max-age=31536000; includeSubDomains"
	handle /onyx-api/* {
		reverse_proxy 127.0.0.1:8090
	}
	handle /onyx-sub/* {
		reverse_proxy 127.0.0.1:8090
	}
	handle /onyx-invite/* {
		reverse_proxy 127.0.0.1:8090
	}
	@web_panel_vless path %s %s/*
	handle @web_panel_vless {
		reverse_proxy 127.0.0.1:10000 {
			transport http {
				versions h2c
			}
			flush_interval -1
		}
	}
	@onyx_panel path %s %s/* /favicon.ico
	handle @onyx_panel {
		reverse_proxy 127.0.0.1:8090
	}
	@web_bridge {
		path /
		method GET
		query bridge=*
	}
	handle @web_bridge {
		reverse_proxy 127.0.0.1:8080 {
			transport http {
				response_header_timeout 40s
			}
			header_down Referrer-Policy "no-referrer"
			header_down X-Content-Type-Options "nosniff"
		}
	}
	handle {
		reverse_proxy 127.0.0.1:8080 {
			transport http {
				response_header_timeout 40s
			}
			header_down Content-Security-Policy "%s"
			header_down Referrer-Policy "no-referrer"
			header_down X-Content-Type-Options "nosniff"
		}
	}
	handle_errors {
		header {
			Cache-Control "no-store"
			Content-Security-Policy "%s"
			Permissions-Policy "camera=(), microphone=(), geolocation=()"
			Referrer-Policy "strict-origin-when-cross-origin"
			X-Content-Type-Options "nosniff"
			X-Frame-Options "DENY"
			Strict-Transport-Security "max-age=31536000; includeSubDomains"
		}
		respond "{http.error.status_code} {http.error.status_text}" {http.error.status_code}
	}
}
http://%s {
	redir https://%s{uri} permanent
}
`, i.Email, i.Domain, i.XrayPath, i.XrayPath, i.PanelPath, i.PanelPath, landing.PublicCSP, landing.PublicCSP, i.Domain, i.Domain)
}

//go:embed helpers/*
var bootstrapHelpers embed.FS

// RenderBootstrap is pure. It emits candidate fresh-install artifacts with
// explicit secrets supplied by its caller; it does not generate credentials,
// touch the host or claim an authorized production installation.
func RenderBootstrap(i BootstrapInput) (BootstrapPlan, error) {
	p := BootstrapPlan{ProductionAllowed: false, CoreAssets: BootstrapCoreAssets(i.TUICCoreSHA256), Directories: []BootstrapDirectory{}, Artifacts: []BootstrapArtifact{}, Services: []BootstrapService{}, Blockers: []string{
		"production entry point and real service qualification remain locked",
		"native WEB relay and frozen Caddy contracts rendered; real transport and HTTPS health still unqualified",
		"real package/user/group creation, TLS issuance/sync, native worker composition and ownership-aware transactions unqualified",
		"external core redistribution and signed offline bundle not supplied by this renderer",
	}}
	if e := validBootstrap(i); e != nil {
		return BootstrapPlan{}, e
	}
	for _, account := range []BootstrapAccount{
		{"caddy", "caddy", "/var/lib/caddy", "/usr/sbin/nologin", true, true, "preserve existing account; verify system UID/group/home"},
		{"tproxy", "tproxy", "/nonexistent", "/usr/sbin/nologin", true, false, "preserve; verify service credential and public-site read access"},
		{"mtproxy", "mtproxy", "/nonexistent", "/usr/sbin/nologin", true, false, "preserve; verify binary traversal and environment/public config read access"},
		{"xray", "xray", "/var/lib/onyx-panel-xray", "/usr/sbin/nologin", true, true, "preserve; verify xray/TUIC config and TLS key read access"},
		{"onyx-openflux", "onyx-openflux", "/var/lib/onyx-openflux", "/usr/sbin/nologin", true, true, "preserve; optional per-profile service only"},
	} {
		p.Accounts = append(p.Accounts, account)
	}

	dir := func(path string, mode uint32, owner, group string) {
		p.Directories = append(p.Directories, BootstrapDirectory{path, mode, owner, group})
	}
	for _, a := range []BootstrapDirectory{
		{"/etc/onyx-panel", 0710, "root", "onyx-openflux"}, {"/etc/onyx-panel/awg", 0700, "root", "root"}, {"/etc/onyx-panel/openflux", 0750, "root", "onyx-openflux"},
		{"/var/lib/onyx-panel", 0700, "root", "root"}, {"/var/lib/onyx-panel/backups", 0700, "root", "root"}, {"/var/lib/onyx-panel/probes", 0700, "root", "root"},
		{"/var/lib/onyx-panel-update", 0700, "root", "root"}, {UpdatePackagesPath, 0700, "root", "root"}, {"/var/lib/onyx-panel-components/packages", 0700, "root", "root"},
		{"/var/lib/onyx-panel-components", 0700, "root", "root"}, {"/etc/tproxy-server", 0750, "root", "tproxy"},
		{"/etc/mtproxy", 0750, "root", "mtproxy"}, {"/srv/tproxy-site", 0750, "root", "tproxy"},
		{"/etc/caddy", 0750, "root", "caddy"}, {"/var/lib/caddy", 0750, "caddy", "caddy"},
		{"/etc/onyx-panel-xray", 0750, "root", "xray"}, {"/etc/onyx-panel-xray/tls", 0750, "root", "xray"},
		{"/var/lib/onyx-panel-xray", 0700, "xray", "xray"}, {"/etc/onyx-panel-tuic", 0750, "root", "xray"},
		{"/var/lib/onyx-panel-tuic", 0700, "xray", "xray"}, {"/opt/onyx-panel/xray", 0755, "root", "root"},
		{"/opt/onyx-panel/openflux", 0755, "root", "root"}, {"/var/lib/onyx-openflux", 0700, "onyx-openflux", "onyx-openflux"}, {"/etc/unbound/unbound.conf.d", 0755, "root", "root"}, {"/opt/MTProxy/objs/bin", 0755, "root", "root"},
		{DashboardFontsPath,0755,"root","root"},
		{"/opt/onyx-next", 0755, "root", "root"}, {"/opt/onyx-next/cores", 0755, "root", "root"},
		{"/etc/systemd/system/caddy.service.d", 0755, "root", "root"},
	} {
		dir(a.Path, a.Mode, a.Owner, a.Group)
	}
	add := func(path string, mode uint32, owner, group string, sensitive bool, b []byte) {
		p.Artifacts = append(p.Artifacts, BootstrapArtifact{path, mode, owner, group, sensitive, append([]byte(nil), b...)})
	}
	txt := func(path string, mode uint32, group string, sensitive bool, s string) {
		add(path, mode, "root", group, sensitive, []byte(s))
	}
	js := func(path string, mode uint32, group string, sensitive bool, v any) error {
		b, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			return e
		}
		b = append(b, '\n')
		add(path, mode, "root", group, sensitive, b)
		return nil
	}
	unit := func(name, policy, body string) {
		txt("/etc/systemd/system/"+name, 0644, "root", name == "onyx-panel.service", body)
		p.Services = append(p.Services, BootstrapService{name, policy})
	}
	// Per-install private material; never copied to an immutable signed release.
	txt("/etc/onyx-panel/primary-secret", 0600, "root", true, i.PrimarySecret+"\n")
	txt("/etc/onyx-panel/mtproto-host", 0600, "root", true, i.MTProtoHost+"\n")
	txt("/etc/onyx-panel/xray-path", 0600, "root", true, i.XrayPath+"\n")
	txt("/etc/onyx-panel/caddy-owned", 0600, "root", false, "ONYX_PANEL_V2_CADDY_OWNER\n")
	add("/var/lib/onyx-panel/session.key", 0600, "root", "root", true, i.SessionKey)
	// Derive an independent raw URL bearer from already cryptographically
	// random per-install session material under a distinct domain label.
	// The candidate app never needs to mint federation credentials on startup.
	node := hmac.New(sha256.New, i.SessionKey)
	_, _ = node.Write([]byte("onyx-panel/federation-node-api/v1"))
	txt("/var/lib/onyx-panel/api.key", 0600, "root", true, base64.RawURLEncoding.EncodeToString(node.Sum(nil))+"\n")

	add(TUICBridgeKeyPath, 0600, "root", "root", true, i.TUICBridgeKey)
	txt(TUICBridgePortPath, 0600, "root", false, "10087\n")
	for _, a := range p.CoreAssets {
		if a.Name == "OpenFlux" {
			txt(OpenFluxDigestPath, 0600, "root", false, a.Hash+"\n")
		}
	}
	add(ReleasePublicKeyPath, 0644, "root", "root", false, i.ReleasePublicKey)
	add(QualificationKeyPath, 0644, "root", "root", false, i.QualificationPublicKey)
	txt(TUICDigestPath, 0600, "root", false, i.TUICCoreSHA256+"\n")
	txt(XrayDigestPath, 0600, "root", false, i.XrayCoreSHA256+"\n")
	if e := js("/var/lib/onyx-panel/data.json", 0600, "root", true, protocols.Object{"admin": protocols.Object{"user": i.AdminName, "hash": i.AdminHash}, "expires": protocols.Object{}, "logins": []any{}, "seen_devices": []any{}, "api_keys": []any{}, "totp": protocols.Object{}}); e != nil {
		return BootstrapPlan{}, e
	}
	if e := js("/etc/onyx-panel/users.json", 0600, "root", true, protocols.Object{"users": []any{}, "subscriptions": []any{}}); e != nil {
		return BootstrapPlan{}, e
	}
	if e := js("/var/lib/onyx-panel/traffic.json", 0600, "root", true, protocols.Object{}); e != nil {
		return BootstrapPlan{}, e
	}
	if e := js("/etc/tproxy-server/config.json", 0640, "tproxy", false, protocols.Object{"public_hostname": i.Domain, "listen": "127.0.0.1:8080", "admin_listen": "127.0.0.1:8081", "public_dir": "/srv/tproxy-site", "profiles_file": "/run/credentials/tproxy-server.service/profiles.json"}); e != nil {
		return BootstrapPlan{}, e
	}
	if e := js("/etc/tproxy-server/profiles.json", 0400, "tproxy", true, protocols.Object{"profiles": []protocols.Object{{"name": "default", "secret": i.PrimarySecret, "backend": "127.0.0.1:2398", "carrier_mode": "https"}}}); e != nil {
		return BootstrapPlan{}, e
	}
	mtSecret := i.PrimarySecret
	if len(mtSecret) == 34 {
		mtSecret = mtSecret[2:]
	}
	txt("/etc/mtproxy/mtproxy.env", 0640, "mtproxy", true, "MTPROXY_SECRET="+mtSecret+"\nMTPROXY_WORKERS=1\nMTPROXY_MAX_CONNECTIONS=4096\n")
	// Empty TLS-dependent profile set, no fake certificates/keys or public
	// listeners created by rendering. Native config renderers handle additions.
	x, err := protocols.RenderXray(protocols.XrayRenderConfig{Path: i.XrayPath, TLSReady: false, TUICManagedExternally: true, TUICStatsAddress: "127.0.0.1:10086", TUICBridgeKey: i.TUICBridgeKey, TUICBridgePort: 10087, TUICBridgeOccupied: []int{}}, nil)
	if err != nil {
		return BootstrapPlan{}, err
	}
	if err = js("/etc/onyx-panel-xray/config.json", 0640, "xray", true, x); err != nil {
		return BootstrapPlan{}, err
	}
	if err = js("/etc/onyx-panel-tuic/config.json", 0640, "xray", true, protocols.Object{"log": protocols.Object{"level": "warn"}, "inbounds": []any{}, "outbounds": []protocols.Object{{"type": "direct", "tag": "direct"}}}); err != nil {
		return BootstrapPlan{}, err
	}
	for _, helper := range []string{"onyx-panel-awg-run", "onyx-panel-awg-up", "onyx-panel-awg-down", "onyx-panel-sync-tls", "refresh-mtproxy-config"} {
		data, err := bootstrapHelpers.ReadFile("helpers/" + helper)
		if err != nil {
			return BootstrapPlan{}, err
		}
		txt("/usr/local/sbin/"+helper, 0750, "root", false, string(data))
	}
	fw, err := protocols.RenderFirewall(protocols.DeploymentState{}, nil)
	if err != nil {
		return BootstrapPlan{}, err
	}
	txt("/usr/local/sbin/onyx-panel-user-firewall", fw.Script.Mode, "root", false, fw.Script.Content)
	// Independent base table keeps primary MTProto and local controller ports
	// private even when per-user firewall rules are replaced. No global flush.
	txt("/etc/tproxy-server/firewall.nft", 0640, "root", false, `table inet tproxy_backend {
	chain local_backend {
		type filter hook input priority -10; policy accept;
		iifname != "lo" tcp dport { 2398, 8888, 8080, 8081, 8090, 10000, 10085, 10086, 10087-10119 } drop
	}
}
`)
	publication, err := landing.Externalize(landing.StandardHTML())
	if err != nil {
		return BootstrapPlan{}, err
	}
	txt("/srv/tproxy-site/index.html", 0640, "tproxy", false, publication.HTML)
	if publication.CSSName != "" {
		txt("/srv/tproxy-site/"+publication.CSSName, 0640, "tproxy", false, publication.CSS)
	}
	if publication.JSName != "" {
		txt("/srv/tproxy-site/"+publication.JSName, 0640, "tproxy", false, publication.JS)
	}
	txt("/var/lib/onyx-panel/site-source.html", 0600, "root", true, landing.StandardHTML())
	txt("/etc/caddy/Caddyfile", 0640, "caddy", true, freshCaddy(i))
	txt("/etc/systemd/system/caddy.service.d/tproxy.conf", 0644, "root", true, fmt.Sprintf("[Service]\nEnvironment=TPROXY_HOSTNAME=%s\nEnvironment=TPROXY_SITE_ROOT=/srv/tproxy-site\nEnvironment=ACME_EMAIL=%s\nReadWritePaths=/etc/caddy\n", i.Domain, i.Email))
	// No version stamp/installation credentials success marker is emitted.
	// Only the future verified activator may publish the installed version.
	unit("onyx-panel.service", "after-full-install-and-health", unitService("Onyx Panel native Go", "network-online.target caddy.service tproxy-server.service mtproxy.service onyx-panel-firewall.service", "network-online.target", fmt.Sprintf(`Type=simple
User=root
Group=root
UMask=0077
WorkingDirectory=/opt/onyx-next/current
ExecStart=%s --root / --listen 127.0.0.1:8090 --panel-path ${ONYX_PANEL_PATH} --domain ${ONYX_DOMAIN}
Environment=ONYX_DOMAIN=%s
Environment=ONYX_MTPROTO_HOST=%s
Environment=ONYX_PANEL_PATH=%s
Restart=always
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ReadWritePaths=/var/lib/onyx-panel /etc/onyx-panel /srv/tproxy-site
`, NativePanelBinary, i.Domain, i.MTProtoHost, i.PanelPath), true))
	// Updater is separate and on demand; never scheduled by a timer.
	unit(NativeUpdateUnitName, "on-demand-after-authenticated-queue", NativeUpdateUnitContent())
	unit(NativeComponentUnitName, "on-demand-after-authenticated-queue", NativeComponentUnitContent())
	unit(NativeSystemJobUnitName, "after-qualified-system-job-supervisor", NativeSystemJobUnitContent())
	unit(NativeSystemJobTimerName, "disabled-until-qualified-module-restart-supervisor", NativeSystemJobTimerContent())
	unit(NativeRestoreJobUnitName, "after-qualified-external-restore-supervisor", NativeRestoreJobUnitContent())
	unit(NativeRestoreJobTimerName, "disabled-until-qualified-external-restore-supervisor", NativeRestoreJobTimerContent())
	unit("caddy.service", "after-validated-config-and-domain", unitService("Caddy Onyx HTTPS reverse proxy", "network-online.target", "network-online.target", `Type=notify
User=caddy
Group=caddy
Environment=HOME=/var/lib/caddy
Environment=XDG_DATA_HOME=/var/lib/caddy
Environment=XDG_CONFIG_HOME=/etc/caddy
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile --adapter caddyfile
ExecReload=/bin/kill -USR1 $MAINPID
Restart=on-failure
RestartSec=3s
TimeoutStopSec=10s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateDevices=true
PrivateTmp=true
ProtectHome=true
ProtectProc=invisible
ProtectSystem=full
ProcSubset=pid
ReadOnlyPaths=/srv/tproxy-site
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
RestrictRealtime=true
LockPersonality=true
`, true))
	unit("tproxy-server.service", "after-MTProto-and-verified-profile", unitService("Onyx WEB relay", "network-online.target mtproxy.service tproxy-firewall.service", "network-online.target mtproxy.service", `Type=simple
User=tproxy
Group=tproxy
LoadCredential=profiles.json:/etc/tproxy-server/profiles.json
ExecStart=/usr/local/bin/tproxy-server -config /etc/tproxy-server/config.json
Restart=on-failure
RestartSec=3s
TimeoutStopSec=20s
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateDevices=true
PrivateTmp=true
ProtectClock=true
ProtectControlGroups=true
ProtectHome=true
ProtectHostname=true
ProtectKernelLogs=true
ProtectKernelModules=true
ProtectKernelTunables=true
ProtectProc=invisible
ProtectSystem=strict
ProcSubset=pid
ReadOnlyPaths=-/srv/tproxy-site
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
CapabilityBoundingSet=
IPAddressDeny=any
IPAddressAllow=localhost
SystemCallArchitectures=native
SystemCallFilter=@system-service
UMask=0077
`, true))
	unit("mtproxy.service", "after-verified-public-Telegram-config", unitService("Onyx MTProto primary backend", "network-online.target tproxy-firewall.service", "network-online.target", `Type=simple
User=mtproxy
Group=mtproxy
EnvironmentFile=/etc/mtproxy/mtproxy.env
Environment=MTPROXY_WORKERS=1
Environment=MTPROXY_MAX_CONNECTIONS=4096
WorkingDirectory=/opt/MTProxy
ExecStart=/opt/MTProxy/objs/bin/mtproto-proxy -u mtproxy -p 8888 -H 2398 -S ${MTPROXY_SECRET} --aes-pwd /etc/mtproxy/proxy-secret /etc/mtproxy/proxy-multi.conf -M ${MTPROXY_WORKERS} -C ${MTPROXY_MAX_CONNECTIONS}
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateDevices=true
PrivateTmp=true
ProtectHome=true
ProtectProc=invisible
ProtectSystem=strict
ProcSubset=pid
ReadOnlyPaths=/etc/mtproxy
RestrictAddressFamilies=AF_INET AF_INET6
RestrictNamespaces=true
RestrictRealtime=true
LockPersonality=true
`, true))
	unit("tproxy-firewall.service", "after-native-base-firewall-validation", `[Unit]
Description=Configure local proxy backend ports
After=nftables.service
PartOf=nftables.service
Before=mtproxy.service tproxy-server.service

[Service]
Type=oneshot
RemainAfterExit=true
ExecStart=-/usr/sbin/nft delete table inet tproxy_backend
ExecStart=/usr/sbin/nft -f /etc/tproxy-server/firewall.nft
ExecReload=-/usr/sbin/nft delete table inet tproxy_backend
ExecReload=/usr/sbin/nft -f /etc/tproxy-server/firewall.nft
ExecStop=-/usr/sbin/nft delete table inet tproxy_backend

[Install]
WantedBy=multi-user.target
`)
	unit("onyx-panel-firewall.service", "after-validated-owned-rules", unitService("Onyx owned user firewall", "network-online.target", "network-online.target", `Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=/opt/onyx-next/current/bin/onyx-helper firewall-init
RemainAfterExit=true
`, true))
	unit("onyx-panel-xray.service", "after-verified-Xray-config", unitService("Onyx Xray VLESS and Hysteria2", "network-online.target caddy.service", "network-online.target", `Type=simple
User=xray
Group=xray
ExecStart=/opt/onyx-panel/xray/xray run -config /etc/onyx-panel-xray/config.json
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/onyx-panel-xray
`, true))
	unit("onyx-panel-tuic.service", "disabled-until-active-TUIC-and-TLS", NativeTUICUnitContent())
	// Profile-specific unit remains dormant; pre-existing approved helper
	// artifacts must be supplied by the bundle, not generated as fake commands.
	unit("onyx-panel-awg@.service", "disabled-until-profile-and-verified-helpers", unitService("Onyx independent AmneziaWG profile %i", "network-online.target onyx-panel-firewall.service", "network-online.target", `Type=simple
User=root
Group=root
UMask=0077
Environment=WG_PROCESS_FOREGROUND=1
Environment=LOG_LEVEL=error
ExecStartPre=-/usr/local/sbin/onyx-panel-awg-down %i
ExecStart=/usr/local/sbin/onyx-panel-awg-run %i
ExecStartPost=/usr/local/sbin/onyx-panel-awg-up %i
ExecStopPost=-/usr/local/sbin/onyx-panel-awg-down %i
Restart=on-failure
RestartSec=2
`, true))
	unit("onyx-panel-sync-tls.service", "only-after-live-TLS-and-verified-helper", unitService("Synchronize Caddy certificate for Onyx Xray/TUIC", "caddy.service", "", `Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=/usr/local/sbin/onyx-panel-sync-tls --maintain
TimeoutStartSec=180
`, false))
	unit("onyx-panel-sync-tls.timer", "disabled-until-TLS-helper-qualified", `[Unit]
Description=Refresh Onyx Panel TLS material

[Timer]
OnBootSec=5min
OnUnitActiveSec=6h
RandomizedDelaySec=15min
Persistent=true
Unit=onyx-panel-sync-tls.service

[Install]
WantedBy=timers.target
`)
	unit("refresh-mtproxy-config.service", "disabled-until-signed-helper-and-authorized-egress", unitService("Refresh official MTProxy routing configuration", "network-online.target", "", `Type=oneshot
ExecStart=/usr/local/sbin/refresh-mtproxy-config
ProtectProc=invisible
ProcSubset=pid
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/etc/mtproxy /var/lib/onyx-panel /run/lock
`, false))
	unit("refresh-mtproxy-config.timer", "disabled-until-refresh-helper-qualified", `[Unit]
Description=Daily official MTProxy routing refresh

[Timer]
OnBootSec=10m
OnUnitActiveSec=1d
RandomizedDelaySec=1h
Persistent=true
Unit=refresh-mtproxy-config.service

[Install]
WantedBy=timers.target
`)
	// Owned drop-in only, never replace shared unbound.conf. Installer must
	// check that distribution config includes this directory and port 53.
	txt("/etc/unbound/unbound.conf.d/onyx-panel.conf", 0644, "root", false, `# Onyx Panel unbound
server:
    interface: 127.0.0.1
    interface: ::1
    port: 53
    do-ip4: yes
    do-ip6: yes
    do-udp: yes
    do-tcp: yes
    prefer-ip6: no
    access-control: 127.0.0.0/8 allow
    access-control: ::1 allow
    hide-identity: yes
    hide-version: yes
    qname-minimisation: yes
    minimal-responses: yes
    prefetch: yes
    cache-max-ttl: 3600
    num-threads: 2
    so-reuseport: yes
    rrset-cache-size: 64m
    msg-cache-size: 64m
    local-zone: "." transparent
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 1.0.0.1@853#cloudflare-dns.com
    forward-addr: 9.9.9.9@853#dns.quad9.net
    forward-addr: 149.112.112.112@853#dns.quad9.net
`)
	seen := map[string]bool{}
	for _, d := range p.Directories {
		if seen[d.Path] {
			return BootstrapPlan{}, errors.New("duplicate bootstrap directory")
		}
		seen[d.Path] = true
	}
	for _, a := range p.Artifacts {
		if seen[a.Path] {
			return BootstrapPlan{}, errors.New("duplicate bootstrap path")
		}
		seen[a.Path] = true
	}
	sort.Slice(p.Directories, func(a, b int) bool { return p.Directories[a].Path < p.Directories[b].Path })
	sort.Slice(p.Artifacts, func(a, b int) bool { return p.Artifacts[a].Path < p.Artifacts[b].Path })
	sort.Slice(p.Services, func(a, b int) bool { return p.Services[a].Name < p.Services[b].Name })
	return p, nil
}

// RenderBootstrapFixture creates only new files under a private empty
// temporary root, using planned modes but not pretending to chown real
// accounts. Owner/group intent remains explicit in the plan.
func RenderBootstrapFixture(root string, i BootstrapInput) (BootstrapPlan, error) {
	p, err := RenderBootstrap(i)
	if err != nil {
		return p, err
	}
	if err = privateTemp(root); err != nil {
		return p, err
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		return p, errors.New("fresh bootstrap fixture root must be empty")
	}
	for _, d := range p.Directories {
		path := filepath.Join(root, strings.TrimPrefix(d.Path, "/"))
		if err = os.MkdirAll(path, os.FileMode(d.Mode)); err != nil {
			return p, err
		}
		if err = os.Chmod(path, os.FileMode(d.Mode)); err != nil {
			return p, err
		}
	}
	for _, a := range p.Artifacts {
		path := filepath.Join(root, strings.TrimPrefix(a.Path, "/"))
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return p, err
		}
		if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return p, errors.New("fresh bootstrap artifact collision")
		}
		if err = write(path, a.Content, os.FileMode(a.Mode)); err != nil {
			return p, err
		}
	}
	return p, nil
}

// Useful for fixture parsers and diagnostics; does not expose private content.
func (p BootstrapPlan) Artifact(path string) (BootstrapArtifact, bool) {
	for _, a := range p.Artifacts {
		if a.Path == path {
			a.Content = append([]byte(nil), a.Content...)
			return a, true
		}
	}
	return BootstrapArtifact{}, false
}
