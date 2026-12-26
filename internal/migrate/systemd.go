package migrate

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

const PanelService = "onyx-panel.service"
const SystemctlPath = "/usr/bin/systemctl"

var maintenanceTimers = []string{"onyx-panel-traffic.timer", "onyx-panel-metrics.timer", "onyx-panel-sync-tls.timer"}
var writeServices = []string{"onyx-panel-traffic.service", "onyx-panel-metrics.service", "onyx-panel-sync-tls.service", "onyx-panel-web-update.service", "onyx-panel-component-update.service", NativeRestoreJobUnitName, NativeSystemJobUnitName}

// CommandSpec is a fixed, typed invocation for a separately injected
// command executor. This preview supplies NO production executor.
type CommandSpec struct {
	Executable  string
	Args        []string
	Environment []string
	FixtureRoot string
}
type CommandResult struct {
	ExitCode int
	Stdout   []byte
}
type CommandExecutor interface {
	Run(context.Context, CommandSpec) (CommandResult, error)
}
type CandidateValidator func(context.Context, Candidate) error
type CandidateHealth func(context.Context, Candidate) error

// MaintenanceState is a private receipt of the originally active maintenance
// timers. No data-plane VPN service is accepted in this allowlist.
type MaintenanceState struct {
	ActiveTimers  []string `json:"active_timers"`
	EnabledTimers []string `json:"enabled_timers,omitempty"`
}
type ReleaseRunner interface {
	Runner
	CaptureMaintenance(context.Context) (MaintenanceState, error)
	QuiesceMaintenance(context.Context, MaintenanceState) error
	EnsureMaintenanceQuiesced(context.Context, MaintenanceState) error
	RestoreMaintenance(context.Context, MaintenanceState) error
}
type SystemdRunner struct {
	root      string
	permit    *RuntimePermit
	executor  CommandExecutor
	validator CandidateValidator
	health    CandidateHealth
}

// NewFixtureSystemdRunner accepts only a private temporary root, and expects
// a simulated executor. There is intentionally no exec.Command implementation.
func NewFixtureSystemdRunner(root string, executor CommandExecutor, validator CandidateValidator, health CandidateHealth) (*SystemdRunner, error) {
	if err := privateTemp(root); err != nil {
		return nil, err
	}
	if executor == nil || validator == nil || health == nil {
		return nil, errors.New("explicit fixture command, validation and health callbacks required")
	}
	return &SystemdRunner{root: root, executor: executor, validator: validator, health: health}, nil
}

// NewProductionSystemdRunner cannot be enabled in the source preview. A
// future qualified implementation will need a trusted process runner,
// approved root, exact binary identity and service/DBus environment controls.
func NewProductionSystemdRunner(_ CommandExecutor, _ CandidateValidator, _ CandidateHealth) (*SystemdRunner, error) {
	return nil, ErrProductionLocked
}
func containsName(list []string, u string) bool {
	for _, v := range list {
		if v == u {
			return true
		}
	}
	return false
}
func validMaintenance(m MaintenanceState) bool {
	seen := map[string]bool{}
	for _, u := range m.ActiveTimers {
		if !containsName(maintenanceTimers, u) || seen[u] {
			return false
		}
		seen[u] = true
	}
	for _, u := range m.EnabledTimers {
		if !containsName(maintenanceTimers, u) {
			return false
		}
	}
	return true
}
func (r *SystemdRunner) call(ctx context.Context, args ...string) (CommandResult, error) {
	if r.root == "/" {
		if _, ok := r.permit.AuthorityIdentity(); !ok || !LiveExecutionAllowed() {
			return CommandResult{}, ErrProductionLocked
		}
	} else if err := privateTemp(r.root); err != nil {
		return CommandResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return CommandResult{}, err
	}
	// Strict verb/unit combinations; status inspection has two allowed fields.
	allowed := false
	if len(args) == 1 && args[0] == "daemon-reload" {
		allowed = true
	}
	if len(args) == 2 && (args[0] == "start" || args[0] == "stop") {
		allowed = args[1] == PanelService || containsName(maintenanceTimers, args[1])
	}
	if len(args) == 4 && args[0] == "show" && (args[1] == "--property=LoadState" || args[1] == "--property=ActiveState" || (r.root == "/" && args[1] == "--property=UnitFileState")) && args[2] == "--value" {
		allowed = args[3] == PanelService || containsName(maintenanceTimers, args[3]) || containsName(writeServices, args[3])
	}
	if r.root == "/" && len(args) == 2 && (args[0] == "enable" || args[0] == "disable" || args[0] == "start" || args[0] == "stop") && (containsName(maintenanceTimers, args[1]) || (args[1] == NativeSystemJobTimerName || args[1] == NativeRestoreJobTimerName)) {
		allowed = true
	}
	if r.root == "/" && len(args) == 4 && args[0] == "show" && args[2] == "--value" && ((args[1] == "--property=MainPID" && args[3] == PanelService) || ((args[1] == "--property=LoadState" || args[1] == "--property=ActiveState" || args[1] == "--property=UnitFileState") && (args[3] == NativeSystemJobTimerName || args[3] == NativeRestoreJobTimerName))) {
		allowed = true
	}
	if r.root == "/" && len(args) == 4 && args[0] == "show" && args[2] == "--value" && args[3] == "tproxy-server.service" && (args[1] == "--property=MainPID" || args[1] == "--property=ActiveState") {
		allowed = true
	}
	if r.root == "/" && len(args) == 4 && args[0] == "show" && args[2] == "--value" && args[3] == preflightXrayUnit && (args[1] == "--property=MainPID" || args[1] == "--property=ActiveState") {
		allowed = true
	}
	if r.root == "/" && len(args) == 4 && args[0] == "show" && args[2] == "--value" && args[3] == preflightTUICUnit && (args[1] == "--property=LoadState" || args[1] == "--property=MainPID" || args[1] == "--property=ActiveState" || args[1] == "--property=UnitFileState") {
		allowed = true
	}
	if !allowed {
		return CommandResult{}, errors.New("systemd invocation outside approved migration contract")
	}
	argv := append([]string{"--no-pager", "--no-ask-password"}, args...)
	timeout, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	result, err := r.executor.Run(timeout, CommandSpec{Executable: SystemctlPath, Args: argv, Environment: []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}, FixtureRoot: r.root})
	if err != nil || result.ExitCode != 0 || len(result.Stdout) > 4096 {
		return CommandResult{}, fmt.Errorf("fixture systemctl %s failed", args[0])
	}
	return result, nil
}
func (r *SystemdRunner) state(ctx context.Context, u string, optional bool) (string, error) {
	loaded, err := r.call(ctx, "show", "--property=LoadState", "--value", u)
	if err != nil {
		return "", err
	}
	l := strings.TrimSpace(string(loaded.Stdout))
	if l == "not-found" && optional {
		return "absent", nil
	}
	if l != "loaded" {
		return "", errors.New("systemd unit load state not qualified")
	}
	active, err := r.call(ctx, "show", "--property=ActiveState", "--value", u)
	if err != nil {
		return "", err
	}
	a := strings.TrimSpace(string(active.Stdout))
	if a != "active" && a != "inactive" {
		return "", errors.New("systemd unit is neither stably active nor inactive")
	}
	return a, nil
}
func (r *SystemdRunner) Preflight(ctx context.Context, c Candidate) error {
	if c.Root != r.root || c.Generation != "next" || !filepath.IsAbs(c.Binary) || !filepath.IsAbs(c.Unit) {
		return errors.New("invalid candidate preflight scope")
	}
	return r.validator(ctx, c)
}
func (r *SystemdRunner) StopPanel(ctx context.Context) error {
	state, err := r.state(ctx, PanelService, false)
	if err != nil {
		return err
	}
	if state == "inactive" {
		return nil
	}
	if _, err = r.call(ctx, "stop", PanelService); err != nil {
		return err
	}
	state, err = r.state(ctx, PanelService, false)
	if err != nil || state != "inactive" {
		return errors.New("panel did not become inactive")
	}
	return nil
}
func (r *SystemdRunner) ReloadPanelUnit(ctx context.Context) error {
	_, err := r.call(ctx, "daemon-reload")
	return err
}
func (r *SystemdRunner) StartPanel(ctx context.Context) error {
	state, err := r.state(ctx, PanelService, false)
	if err != nil {
		return err
	}
	if state == "active" {
		return nil
	}
	if _, err = r.call(ctx, "start", PanelService); err != nil {
		return err
	}
	state, err = r.state(ctx, PanelService, false)
	if err != nil || state != "active" {
		return errors.New("panel failed to become active")
	}
	return nil
}
func (r *SystemdRunner) Health(ctx context.Context, c Candidate) error {
	if c.Root != r.root || (c.Generation != "legacy" && c.Generation != "next") {
		return errors.New("invalid panel health scope")
	}
	state, err := r.state(ctx, PanelService, false)
	if err != nil || state != "active" {
		return errors.New("panel service not active")
	}
	return r.health(ctx, c) // future backend must verify API/protocol health, not just systemd status
}
func (r *SystemdRunner) checkWriters(ctx context.Context) error {
	for _, u := range writeServices {
		state, err := r.state(ctx, u, true)
		if err != nil {
			return err
		}
		if state == "active" {
			return errors.New("background state writer or update is active; retry only after it finishes")
		}
	}
	return nil
}
func (r *SystemdRunner) CaptureMaintenance(ctx context.Context) (MaintenanceState, error) {
	result := MaintenanceState{ActiveTimers: []string{}}
	panel, err := r.state(ctx, PanelService, false)
	if err != nil || panel != "active" {
		return result, errors.New("legacy panel must be stably active before migration")
	}
	if err = r.checkWriters(ctx); err != nil {
		return result, err
	}
	for _, u := range maintenanceTimers {
		state, err := r.state(ctx, u, true)
		if err != nil {
			return result, err
		}
		if state == "active" {
			result.ActiveTimers = append(result.ActiveTimers, u)
		}
	}
	return result, nil
}
func (r *SystemdRunner) QuiesceMaintenance(ctx context.Context, m MaintenanceState) error {
	if !validMaintenance(m) {
		return errors.New("invalid captured maintenance state")
	}
	// Recheck every timer against the receipt before any stop, preventing an
	// independently enabled timer from escaping this narrow transaction.
	for _, u := range maintenanceTimers {
		state, err := r.state(ctx, u, true)
		if err != nil {
			return err
		}
		if (state == "active") != containsName(m.ActiveTimers, u) {
			return errors.New("maintenance timer state changed during preparation")
		}
	}
	return r.EnsureMaintenanceQuiesced(ctx, m)
}

// EnsureMaintenanceQuiesced is idempotent and supports recovery after a
// partially successful maintenance resume. Uncaptured active timers block
// automatic state restoration rather than being stopped unexpectedly.
func (r *SystemdRunner) EnsureMaintenanceQuiesced(ctx context.Context, m MaintenanceState) error {
	if !validMaintenance(m) {
		return errors.New("invalid captured maintenance state")
	}
	for _, u := range maintenanceTimers {
		state, err := r.state(ctx, u, true)
		if err != nil {
			return err
		}
		if state == "active" {
			if !containsName(m.ActiveTimers, u) {
				return errors.New("uncaptured maintenance timer active during recovery")
			}
			if _, err = r.call(ctx, "stop", u); err != nil {
				return err
			}
			state, err = r.state(ctx, u, false)
			if err != nil || state != "inactive" {
				return errors.New("maintenance timer did not stop")
			}
		}
	}
	return r.checkWriters(ctx)
}
func (r *SystemdRunner) RestoreMaintenance(ctx context.Context, m MaintenanceState) error {
	if !validMaintenance(m) {
		return errors.New("invalid captured maintenance state")
	}
	for _, u := range m.ActiveTimers {
		state, err := r.state(ctx, u, false)
		if err != nil {
			return err
		}
		if state == "inactive" {
			if _, err = r.call(ctx, "start", u); err != nil {
				return err
			}
		}
		state, err = r.state(ctx, u, false)
		if err != nil || state != "active" {
			return errors.New("maintenance timer failed to resume")
		}
	}
	return nil
}
