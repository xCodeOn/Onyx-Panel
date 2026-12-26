package securitypolicy

import (
	"errors"
	"time"
)

type Diagnostic string

const (
	DiagnosticUFW            Diagnostic = "ufw-added"
	DiagnosticUnbound        Diagnostic = "unbound-active"
	DiagnosticUnboundJournal Diagnostic = "unbound-journal"
	DiagnosticNFT            Diagnostic = "nft-panel"
)

type ReadCommand struct {
	Binary    string
	Args      []string
	Timeout   time.Duration
	MaxOutput int
}

// ReadOnlyDiagnostic has a closed command set with no arbitrary arguments.
// Nothing in this package executes commands; use an audited executor separately.
func ReadOnlyDiagnostic(kind Diagnostic) (ReadCommand, error) {
	switch kind {
	case DiagnosticUFW:
		return ReadCommand{"ufw", []string{"show", "added"}, 25 * time.Second, 1 << 20}, nil
	case DiagnosticUnbound:
		return ReadCommand{"systemctl", []string{"is-active", "--quiet", "unbound"}, 10 * time.Second, 4096}, nil
	case DiagnosticUnboundJournal:
		return ReadCommand{"journalctl", []string{"-u", "unbound", "-n", "10", "--no-pager"}, 10 * time.Second, 16384}, nil
	case DiagnosticNFT:
		return ReadCommand{"nft", []string{"list", "table", "inet", "onyx_panel"}, 10 * time.Second, 1 << 20}, nil
	}
	return ReadCommand{}, errors.New("unknown diagnostics command")
}
