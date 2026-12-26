package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

// Adapter must snapshot only owned effects and restore them from the opaque
// private record. In particular firewall adapters must not flush or rewrite
// unmanaged user rules. Relay and adblock adapters must verify real state.
type Adapter interface {
	Validate(context.Context, []host.StagedConfig) error
	Snapshot(context.Context, []host.RuntimeStep) ([]byte, error)
	Apply(context.Context, host.RuntimeStep) error
	Restore(context.Context, []byte, []host.RuntimeStep) error
}
type Runner struct {
	Root                     string
	Commands                 CommandExecutor
	Firewall, Relay, Adblock Adapter
	CheckTimeout             time.Duration
	CheckInterval            time.Duration
	TUICCoreSHA256           string
	BeforeCounterReset       func(context.Context, []host.RuntimeStep) error
	RequireCounterSnapshot   bool
}

var _ host.DeploymentRunner = (*Runner)(nil)

func (r *Runner) call(ctx context.Context, exe string, args ...string) (Result, error) {
	c := Command{exe, args}
	if r.Commands == nil || realLinuxExecutor(r.Commands) && r.Root != "/" || !allowed(r.Root, c) {
		return Result{}, errors.New("runtime command not allowed or unavailable")
	}
	max := 20 * time.Second
	if exe == Xray || exe == SingBox {
		max = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	result, e := r.Commands.Run(ctx, c)
	if e != nil || ctx.Err() != nil || len(result.Stdout) > outputMax {
		return Result{}, errors.New("runtime command failed")
	}
	return result, nil
}
func (r *Runner) ok(ctx context.Context, exe string, args ...string) error {
	v, e := r.call(ctx, exe, args...)
	if e != nil || v.Code != 0 {
		return errors.New("runtime command rejected")
	}
	return nil
}
func (r *Runner) system(ctx context.Context, args ...string) error {
	return r.ok(ctx, Systemctl, args...)
}
func (r *Runner) adapter(a protocols.DeploymentAction) Adapter {
	switch a {
	case protocols.DeployFirewall:
		return r.Firewall
	case protocols.DeployRelay:
		return r.Relay
	case protocols.DeployAdblock:
		return r.Adblock
	}
	return nil
}
func adapterKind(a protocols.DeploymentAction) bool {
	return a == protocols.DeployFirewall || a == protocols.DeployRelay || a == protocols.DeployAdblock
}
func validPorts(a []int) bool {
	prev := 0
	for _, p := range a {
		if p <= prev || p > 65535 {
			return false
		}
		prev = p
	}
	return true
}
func validStep(s host.RuntimeStep) bool {
	noUnit := s.Unit == ""
	noIF := s.Interface == ""
	noNums := s.Port == 0 && s.MTU == 0
	noFW := len(s.TCP) == 0 && len(s.UDP) == 0 && len(s.Routes) == 0
	switch s.Action {
	case protocols.DeployDisable, protocols.DeployEnable, protocols.DeployStart, protocols.DeployCheckActive:
		return directOrAWG(s.Unit) && noIF && noNums && noFW
	case protocols.DeployRestart:
		return (directOrAWG(s.Unit) || s.Unit == host.RelayUnit) && noIF && noNums && noFW
	case protocols.DeployReload, protocols.DeployRelay, protocols.DeployXray, protocols.DeployTUIC, protocols.DeployAdblock:
		return noUnit && noIF && noNums && noFW
	case protocols.DeployCheckPort:
		return noUnit && noIF && s.Port > 0 && s.Port <= 65535 && s.MTU == 0 && noFW
	case protocols.DeployCheckAWG:
		return noUnit && ifaceRE.MatchString(s.Interface) && noNums && noFW
	case protocols.DeployCheckMTU:
		return noUnit && ifaceRE.MatchString(s.Interface) && s.Port == 0 && (s.MTU == protocols.AWG20MTU || s.MTU == protocols.AWG31MTU) && noFW
	case protocols.DeployFirewall:
		if !noUnit || !noIF || !noNums || !validPorts(s.TCP) || !validPorts(s.UDP) || len(s.Routes) > 64 {
			return false
		}
		seen := map[protocols.InterfaceRoute]bool{}
		for _, route := range s.Routes {
			if !ifaceRE.MatchString(route.Input) || !genericIfaceRE.MatchString(route.Output) || seen[route] {
				return false
			}
			seen[route] = true
		}
		return true
	}
	return false
}
func (r *Runner) validateXray(ctx context.Context, file string) error {
	if e := safeStaged(r.Root, file); e != nil {
		return e
	}
	fd, e := syscall.Open(file, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return errors.New("invalid Xray stage")
	}
	f := os.NewFile(uintptr(fd), file)
	defer f.Close()
	// Xray selects parser from filename extension; original host stage ends .new.
	temp, e := os.CreateTemp(stageDir(r.Root), ".xray-*.json")
	if e != nil {
		return errors.New("cannot stage Xray validation")
	}
	name := temp.Name()
	defer os.Remove(name)
	n, e := io.Copy(temp, io.LimitReader(f, host.MaxConfigBytes+1))
	if e != nil || n > host.MaxConfigBytes {
		temp.Close()
		return errors.New("invalid Xray stage size")
	}
	if e = temp.Sync(); e != nil {
		temp.Close()
		return e
	}
	if e = temp.Close(); e != nil {
		return e
	}
	return r.ok(ctx, Xray, "run", "-test", "-config", name)
}

var allowedArtifactPath = regexp.MustCompile("^(/etc/systemd/system/onyx-user-[a-f0-9]{16}\\.service|/etc/onyx-panel/awg/[a-f0-9]{16}\\.(json|conf))$")

func knownArtifact(path string) bool {
	switch path {
	case host.XrayConfig, host.TUICConfig, host.RelayProfiles, host.PanelData, host.Users, host.Reality, host.Routing, host.Warp, host.Cascades, "/usr/local/sbin/onyx-panel-user-firewall":
		return true
	}
	return allowedArtifactPath.MatchString(path)
}
func (r *Runner) Validate(ctx context.Context, configs []host.StagedConfig) error {
	if !cleanRoot(r.Root) || r.Commands == nil {
		return errors.New("runtime executor unavailable")
	}
	seen := map[string]bool{}
	for _, c := range configs {
		if seen[c.Path] || !knownArtifact(c.Path) {
			return errors.New("duplicate staged path")
		}
		seen[c.Path] = true
		if e := safeStaged(r.Root, c.File); e != nil {
			return e
		}
		switch c.Path {
		case host.XrayConfig:
			if e := r.validateXray(ctx, c.File); e != nil {
				return e
			}
		case host.TUICConfig:
			if e := r.validateTUIC(ctx, c.File); e != nil {
				return e
			}
		case host.RelayProfiles:
			if r.Relay == nil {
				return errors.New("relay adapter unavailable")
			}
			{
				if e := r.Relay.Validate(ctx, []host.StagedConfig{c}); e != nil {
					return errors.New("relay validation failed")
				}
			}
		case "/usr/local/sbin/onyx-panel-user-firewall":
			if r.Firewall == nil {
				return errors.New("firewall adapter unavailable")
			}
			{
				if e := r.Firewall.Validate(ctx, []host.StagedConfig{c}); e != nil {
					return errors.New("firewall validation failed")
				}
			}
		}
	}
	if r.Adblock != nil {
		var users []host.StagedConfig
		for _, c := range configs {
			if c.Path == host.Users {
				users = append(users, c)
			}
		}
		if e := r.Adblock.Validate(ctx, users); e != nil {
			return errors.New("adblock registry validation failed")
		}
	}
	return nil
}

type unitState struct{ Unit, Load, Active, Enabled string }

func (r *Runner) readUnit(ctx context.Context, u string) (unitState, error) {
	result, e := r.call(ctx, Systemctl, "show", "--property=LoadState", "--property=ActiveState", "--property=UnitFileState", u)
	if e != nil {
		return unitState{}, e
	}
	fields := map[string]string{}
	for _, line := range strings.Split(result.Stdout, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			if _, exists := fields[k]; exists {
				return unitState{}, errors.New("invalid unit state")
			}
			fields[k] = v
		}
	}
	s := unitState{u, fields["LoadState"], fields["ActiveState"], fields["UnitFileState"]}
	if !validUnitState(s) || (result.Code != 0 && s.Load != "not-found") {
		return unitState{}, errors.New("unsupported or unknown unit state")
	}
	return s, nil
}
func validUnitState(s unitState) bool {
	if !unitOK(s.Unit) && !systemJobUnit(s.Unit) {
		return false
	}
	if s.Load == "not-found" {
		return s.Active == "inactive" && (s.Enabled == "" || s.Enabled == "disabled")
	}
	if s.Load != "loaded" || (s.Active != "active" && s.Active != "inactive") {
		return false
	}
	switch s.Enabled {
	case "enabled", "disabled", "static", "indirect":
		return true
	}
	return false
}

type runtimeSnapshot struct {
	Version   int
	StepsHash string
	Units     []unitState
	Adapters  map[protocols.DeploymentAction][]byte
}

func stepHash(steps []host.RuntimeStep) string {
	b, _ := json.Marshal(steps)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (r *Runner) inventory(steps []host.RuntimeStep) ([]string, map[protocols.DeploymentAction][]host.RuntimeStep, error) {
	if len(steps) > 1024 {
		return nil, nil, errors.New("too many runtime steps")
	}
	units := map[string]bool{}
	adapters := map[protocols.DeploymentAction][]host.RuntimeStep{}
	for _, s := range steps {
		if !validStep(s) {
			return nil, nil, errors.New("invalid typed runtime step")
		}
		if s.Unit != "" {
			units[s.Unit] = true
		}
		if s.Action == protocols.DeployXray {
			units[host.XrayUnit] = true
		}
		if s.Action == protocols.DeployRelay {
			units[host.RelayUnit] = true
		}
		if s.Action == protocols.DeployTUIC {
			units[host.TUICUnit] = true
		}
		if s.Unit == host.RelayUnit && r.Relay == nil {
			return nil, nil, errors.New("relay adapter unavailable")
		}
		if adapterKind(s.Action) {
			if r.adapter(s.Action) == nil {
				return nil, nil, errors.New("required runtime adapter unavailable")
			}
			adapters[s.Action] = append(adapters[s.Action], s)
		}
	}
	if len(adapters[protocols.DeployRelay]) > 0 {
		restarted := false
		for _, s := range steps {
			if s.Action == protocols.DeployRestart && s.Unit == host.RelayUnit {
				restarted = true
			}
		}
		if !restarted {
			return nil, nil, errors.New("relay sync missing runtime restart")
		}
	}
	names := []string{}
	for u := range units {
		names = append(names, u)
	}
	sort.Strings(names)
	return names, adapters, nil
}
func (r *Runner) Snapshot(ctx context.Context, steps []host.RuntimeStep) ([]byte, error) {
	if r.Commands == nil || !cleanRoot(r.Root) {
		return nil, errors.New("runtime unavailable")
	}
	units, adapters, e := r.inventory(steps)
	if e != nil {
		return nil, e
	}
	if resetsCounters(steps) {
		if r.BeforeCounterReset != nil {
			copied := make([]host.RuntimeStep, len(steps))
			for i, s := range steps {
				copied[i] = s
				copied[i].TCP = append([]int(nil), s.TCP...)
				copied[i].UDP = append([]int(nil), s.UDP...)
				copied[i].Routes = append([]protocols.InterfaceRoute(nil), s.Routes...)
			}
			if e := r.BeforeCounterReset(ctx, copied); e != nil {
				return nil, errors.New("pre-reset traffic snapshot failed")
			}
		} else if r.RequireCounterSnapshot || realLinuxExecutor(r.Commands) {
			return nil, errors.New("pre-reset traffic snapshot required")
		}
	}
	snap := runtimeSnapshot{Version: 1, StepsHash: stepHash(steps), Adapters: map[protocols.DeploymentAction][]byte{}}
	for _, u := range units {
		s, e := r.readUnit(ctx, u)
		if e != nil {
			return nil, e
		}
		snap.Units = append(snap.Units, s)
	}
	for _, k := range []protocols.DeploymentAction{protocols.DeployFirewall, protocols.DeployRelay, protocols.DeployAdblock} {
		if s := adapters[k]; len(s) > 0 {
			b, e := r.adapter(k).Snapshot(ctx, s)
			if e != nil || len(b) > 1<<20 {
				return nil, errors.New("runtime adapter snapshot failed")
			}
			snap.Adapters[k] = b
		}
	}
	raw, e := json.Marshal(snap)
	if e != nil || len(raw) > 4<<20 {
		return nil, errors.New("runtime snapshot too large")
	}
	return raw, nil
}
func (r *Runner) wait(ctx context.Context, check func(context.Context) bool) error {
	timeout := r.CheckTimeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 8 * time.Second
	}
	interval := r.CheckInterval
	if interval <= 0 || interval > time.Second {
		interval = 200 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		if ctx.Err() != nil {
			return errors.New("runtime health check timed out")
		}
		if check(ctx) {
			return nil
		}
		t := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			t.Stop()
			return errors.New("runtime health check timed out")
		case <-t.C:
		}
	}
}
func (r *Runner) health(ctx context.Context, u string) error {
	return r.wait(ctx, func(c context.Context) bool { return r.system(c, "is-active", "--quiet", u) == nil })
}
func listening(out string, port int) bool {
	want := strconv.Itoa(port)
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] != "LISTEN" {
			continue
		}
		address := f[3]
		i := strings.LastIndex(address, ":")
		if i >= 0 && address[i+1:] == want {
			return true
		}
	}
	return false
}
func mtuOK(out, iface string, mtu int) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || strings.TrimSuffix(strings.SplitN(f[1], "@", 2)[0], ":") != iface {
			continue
		}
		for i := 2; i+1 < len(f); i++ {
			if f[i] == "mtu" && f[i+1] == strconv.Itoa(mtu) {
				return true
			}
		}
	}
	return false
}
func (r *Runner) syncXray(ctx context.Context) error {
	p := filepath.Join(r.Root, strings.TrimPrefix(host.XrayConfig, "/"))
	real, e := filepath.EvalSymlinks(p)
	if e != nil || real != p {
		return errors.New("invalid published Xray config")
	}
	fd, e := syscall.Open(p, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return errors.New("invalid published Xray config")
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Size() > host.MaxConfigBytes {
		return errors.New("invalid published Xray config")
	}
	var cfg struct {
		Inbounds []json.RawMessage `json:"inbounds"`
	}
	d := json.NewDecoder(io.LimitReader(f, host.MaxConfigBytes+1))
	if e = d.Decode(&cfg); e != nil || cfg.Inbounds == nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid Xray inbounds")
	}
	if len(cfg.Inbounds) == 0 {
		return r.system(ctx, "disable", "--now", host.XrayUnit)
	}
	if e = r.system(ctx, "enable", host.XrayUnit); e != nil {
		return e
	}
	if e = r.system(ctx, "restart", host.XrayUnit); e != nil {
		return e
	}
	return r.health(ctx, host.XrayUnit)
}
func (r *Runner) Execute(ctx context.Context, s host.RuntimeStep) error {
	if !validStep(s) || r.Commands == nil || !cleanRoot(r.Root) {
		return errors.New("invalid runtime operation")
	}
	if adapterKind(s.Action) {
		a := r.adapter(s.Action)
		if a == nil {
			return errors.New("required runtime adapter unavailable")
		}
		if e := a.Apply(ctx, s); e != nil {
			return errors.New("runtime adapter failed")
		}
		return nil
	}
	switch s.Action {
	case protocols.DeployDisable:
		return r.system(ctx, "disable", "--now", s.Unit)
	case protocols.DeployEnable:
		return r.system(ctx, "enable", s.Unit)
	case protocols.DeployReload:
		return r.system(ctx, "daemon-reload")
	case protocols.DeployStart:
		return r.system(ctx, "start", s.Unit)
	case protocols.DeployRestart:
		if s.Unit == host.RelayUnit && r.Relay == nil {
			return errors.New("relay adapter unavailable")
		}
		if e := r.system(ctx, "restart", s.Unit); e != nil {
			return e
		}
		if s.Unit == host.RelayUnit {
			if e := r.health(ctx, s.Unit); e != nil {
				return e
			}
			if v, ok := r.Relay.(interface{ VerifyRelay(context.Context) error }); ok {
				return v.VerifyRelay(ctx)
			}
			return nil
		}
		return nil
	case protocols.DeployCheckActive:
		return r.health(ctx, s.Unit)
	case protocols.DeployCheckPort:
		return r.wait(ctx, func(c context.Context) bool {
			v, e := r.call(c, SS, "-H", "-ltn", "sport = :"+strconv.Itoa(s.Port))
			return e == nil && v.Code == 0 && listening(v.Stdout, s.Port)
		})
	case protocols.DeployCheckAWG:
		return r.wait(ctx, func(c context.Context) bool {
			v, e := r.call(c, AWG, "show", s.Interface, "public-key")
			if e != nil || v.Code != 0 {
				return false
			}
			b, e := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(v.Stdout))
			return e == nil && len(b) == 32
		})
	case protocols.DeployCheckMTU:
		return r.wait(ctx, func(c context.Context) bool {
			v, e := r.call(c, IP, "-o", "link", "show", "dev", s.Interface)
			return e == nil && v.Code == 0 && mtuOK(v.Stdout, s.Interface, s.MTU)
		})
	case protocols.DeployXray:
		return r.syncXray(ctx)
	case protocols.DeployTUIC:
		return r.syncTUIC(ctx)
	}
	return errors.New("unsupported runtime action")
}
func (r *Runner) restoreUnit(ctx context.Context, want unitState) error {
	current, e := r.readUnit(ctx, want.Unit)
	if e != nil {
		return e
	}
	if want.Load == "not-found" {
		if current.Load == "not-found" {
			return nil
		}
		// A formerly absent unit must be deactivated but never claimed restored
		// if its file still exists. Host engine owns file rollback.
		if e = r.system(ctx, "disable", "--now", want.Unit); e != nil {
			return e
		}
		if e = r.system(ctx, "daemon-reload"); e != nil {
			return e
		}
	} else {
		if current.Load != "loaded" {
			return errors.New("rollback unit unavailable")
		}
		if want.Enabled == "enabled" && current.Enabled != "enabled" {
			if e = r.system(ctx, "enable", want.Unit); e != nil {
				return e
			}
		}
		if want.Enabled == "disabled" && current.Enabled != "disabled" {
			if e = r.system(ctx, "disable", want.Unit); e != nil {
				return e
			}
		}
		if want.Active == "active" {
			if want.Unit == host.TUICUnit {
				if e = r.tuicCore(ctx); e != nil {
					return e
				}
			}
			if e = r.system(ctx, "restart", want.Unit); e != nil {
				return e
			}
			if e = r.health(ctx, want.Unit); e != nil {
				return e
			}
			if want.Unit == host.RelayUnit {
				if v, ok := r.Relay.(interface{ VerifyRelay(context.Context) error }); ok {
					if e = v.VerifyRelay(ctx); e != nil {
						return e
					}
				}
			}
		} else if current.Active != "inactive" {
			if e = r.system(ctx, "stop", want.Unit); e != nil {
				return e
			}
		}
	}
	got, e := r.readUnit(ctx, want.Unit)
	if e != nil || got.Load != want.Load || got.Active != want.Active || got.Enabled != want.Enabled {
		return errors.New("unit rollback verification failed")
	}
	return nil
}
func (r *Runner) Restore(ctx context.Context, raw []byte, steps []host.RuntimeStep) error {
	if len(raw) == 0 && len(steps) == 0 {
		return nil
	}
	if len(raw) > 4<<20 {
		return errors.New("runtime snapshot too large")
	}
	units, adapters, e := r.inventory(steps)
	if e != nil {
		return e
	}
	var snap runtimeSnapshot
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&snap); e != nil || d.Decode(new(any)) != io.EOF || snap.Version != 1 || snap.StepsHash != stepHash(steps) || len(snap.Units) != len(units) || len(snap.Adapters) != len(adapters) {
		return errors.New("invalid runtime snapshot")
	}
	for i, s := range snap.Units {
		if !validUnitState(s) || s.Unit != units[i] {
			return errors.New("unexpected runtime unit")
		}
	}
	for k, b := range snap.Adapters {
		if len(adapters[k]) == 0 || len(b) > 1<<20 {
			return errors.New("unexpected adapter snapshot")
		}
	}
	if e = r.system(ctx, "daemon-reload"); e != nil {
		return e
	}
	// Restore owned external state before restarting restored service configs.
	for _, k := range []protocols.DeploymentAction{protocols.DeployAdblock, protocols.DeployRelay, protocols.DeployFirewall} {
		if s := adapters[k]; len(s) > 0 {
			b, ok := snap.Adapters[k]
			if !ok {
				return errors.New("adapter snapshot absent")
			}
			if e = r.adapter(k).Restore(ctx, b, s); e != nil {
				return errors.New("runtime adapter restore failed")
			}
		}
	}
	for _, s := range snap.Units {
		if e = r.restoreUnit(ctx, s); e != nil {
			return e
		}
	}
	return nil
}
