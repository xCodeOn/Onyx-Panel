//go:build linux

package migrate

import (
	"os"
	"testing"
)

func TestGuestRollbackTelemetryPolicy(t *testing.T) {
	before := guestStateFile{[]byte(`{"points":[{"time":100,"nodes":[]}]}`), 0600}
	tests := []struct {
		name string
		body string
		mode uint32
		ok   bool
	}{
		{"unchanged", string(before.Body), 0600, true},
		{"append", `{"points":[{"time":100,"nodes":[]},{"time":101,"nodes":[]}]}`, 0600, true},
		{"append-many", `{"points":[{"time":100,"nodes":[]},{"time":101,"nodes":[]},{"time":102,"nodes":[]}]}`, 0600, true},
		{"deleted", `{"points":[]}`, 0600, false},
		{"rewritten", `{"points":[{"time":99,"nodes":[]},{"time":101,"nodes":[]}]}`, 0600, false},
		{"nonempty", `{"points":[{"time":100,"nodes":[]},{"time":101,"nodes":[{}]}]}`, 0600, false},
		{"null", `{"points":[{"time":100,"nodes":[]},{"time":101,"nodes":null}]}`, 0600, false},
		{"duplicate-time", `{"points":[{"time":100,"nodes":[]},{"time":100,"nodes":[]}]}`, 0600, false},
		{"future", `{"points":[{"time":100,"nodes":[]},{"time":103,"nodes":[]}]}`, 0600, false},
		{"changed-mode", string(before.Body), 0644, false},
		{"foreign-field", `{"points":[{"time":100,"nodes":[]},{"time":101,"nodes":[],"x":1}]}`, 0600, false},
		{"format-only", `{ "points": [ { "time": 100, "nodes": [] } ] }`, 0600, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := guestRollbackHistoryEqual(before, guestStateFile{[]byte(tc.body), os.FileMode(tc.mode)}, 101, 102)
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}
