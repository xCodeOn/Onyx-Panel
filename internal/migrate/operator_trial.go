package migrate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"sync/atomic"
	"time"
)

type operatorHostProvenance uint8

const (
	operatorPureVerification operatorHostProvenance = iota
	operatorHostMigrationConsumed
	operatorHostInstalledRun
	operatorHostRecoveryPending
	operatorHostUpdateConsumed
	operatorHostUpdateRecoveryPending
)

type operatorProcessAuthority struct {
	digest    string
	target    string
	binary    string
	operation string
}

var operatorProcess atomic.Pointer[operatorProcessAuthority]

// OperatorTrialBuild reports compile-time availability only. It never grants
// runtime authority or reads a local marker.
func OperatorTrialBuild() bool { return operatorTrialBuild }

func OperatorLiveExecutionAllowed() bool {
	return operatorTrialBuild && os.Geteuid() == 0 && operatorProcess.Load() != nil
}
func LiveExecutionAllowed() bool { return ProductionAllowed() || OperatorLiveExecutionAllowed() }

// NewOperatorRuntimePermit accepts only a host-provenance verified consumed
// migration or exact durable installed-run authorization. Pure verification,
// test fixture roots, build tag alone, environment variables and marker files
// alone cannot enable the process. No production receipt is minted.
func NewOperatorRuntimePermit(v VerifiedOperatorDeploymentAuthorization) (*RuntimePermit, error) {
	if !operatorTrialBuild || os.Geteuid() != 0 {
		return nil, ErrProductionLocked
	}
	a, id, ok := v.Identity()
	if !ok || a.Scope != ScopeOperatorAccepted {
		return nil, errors.New("verified local operator authorization required")
	}
	switch v.hostProvenance {
	case operatorHostMigrationConsumed:
		if a.Operation != OperatorMigratePanel {
			return nil, errors.New("operator migration operation mismatch")
		}
		if current := operatorProcess.Load(); (current == nil || current.digest != id) && a.ExpiresAt <= time.Now().Unix() {
			return nil, errors.New("operator migration activation expired")
		}
	case operatorHostUpdateConsumed:
		if a.Operation != OperatorUpdatePanel {
			return nil, errors.New("operator update operation mismatch")
		}
		if current := operatorProcess.Load(); (current == nil || current.digest != id) && a.ExpiresAt <= time.Now().Unix() {
			return nil, errors.New("operator update activation expired")
		}
	case operatorHostUpdateRecoveryPending:
		if a.Operation != OperatorUpdatePanel {
			return nil, errors.New("operator update recovery operation mismatch")
		}
		if e := VerifyPendingOperatorUpdateRecovery(v); e != nil {
			return nil, e
		}
	case operatorHostInstalledRun:
		if a.Operation != OperatorRunInstalled {
			return nil, errors.New("operator installed operation mismatch")
		}
	case operatorHostRecoveryPending:
		if a.Operation != OperatorMigratePanel {
			return nil, errors.New("operator recovery operation mismatch")
		}
		if e := VerifyPendingOperatorMigrationRecovery(v); e != nil {
			return nil, e
		}
	default:
		return nil, errors.New("operator host provenance unavailable")
	}
	receipt, e := hex.DecodeString(id)
	if e != nil || len(receipt) != sha256.Size {
		return nil, errors.New("operator receipt identity unavailable")
	}
	binary, e := hex.DecodeString(a.PanelSHA256)
	if e != nil || len(binary) != sha256.Size {
		return nil, errors.New("operator panel identity unavailable")
	}
	p := &RuntimePermit{source: a.Source.Version, target: a.Target.Version, operatorTrial: true, operatorOperation: a.Operation}
	copy(p.receiptDigest[:], receipt)
	copy(p.binaryDigest[:], binary)
	authority := &operatorProcessAuthority{digest: id, target: a.Target.Version, binary: a.PanelSHA256, operation: a.Operation}
	if !operatorProcess.CompareAndSwap(nil, authority) {
		existing := operatorProcess.Load()
		if existing == nil || *existing != *authority {
			return nil, errors.New("operator process already bound to another authorization")
		}
	}
	return p, nil
}

func (p *RuntimePermit) OperatorTrial() bool {
	if p == nil || !p.operatorTrial || !OperatorLiveExecutionAllowed() {
		return false
	}
	a := operatorProcess.Load()
	return a != nil && a.digest == hex.EncodeToString(p.receiptDigest[:]) && a.target == p.target && a.binary == hex.EncodeToString(p.binaryDigest[:]) && a.operation == p.operatorOperation
}

// AuthorityIdentity identifies a scoped operator authorization OR an actual
// production receipt, never treats it as an independently passed receipt.
func (p *RuntimePermit) AuthorityIdentity() (string, bool) {
	if p.OperatorTrial() {
		return hex.EncodeToString(p.receiptDigest[:]), true
	}
	return p.ReceiptIdentity()
}
func (p *RuntimePermit) AllowsLive(target, binarySHA256 string) bool {
	if p.OperatorTrial() {
		return target == p.target && binarySHA256 == hex.EncodeToString(p.binaryDigest[:])
	}
	return p.Allows(target, binarySHA256)
}

// OperatorInstalledRuntime distinguishes the exact durable normal-running
// scope from initial migration/recovery authority in the updater process.
func (p *RuntimePermit) OperatorInstalledRuntime() bool {
	return p.OperatorTrial() && p.operatorOperation == OperatorRunInstalled
}
