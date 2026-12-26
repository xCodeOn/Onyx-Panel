package update

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func legacyFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"etc/onyx-panel/version":                       "3.1.5\n",
		"etc/systemd/system/onyx-panel.service":        "[Service]\nEnvironment=ONYX_DOMAIN=private.example\nEnvironment=ONYX_PANEL_PATH=/private-panel-abcdef\n",
		"etc/onyx-panel/primary-secret":                "secret-primary",
		"etc/onyx-panel/users.json":                    `{"users":[{"name":"private client","secret":"private-token"}],"subscriptions":[{"key":"private-sub"}]}`,
		"var/lib/onyx-panel/data.json":                 `{"admin":{"user":"private-user","hash":"private-hash"},"arbitrary":{"future":true}}`,
		"var/lib/onyx-panel/session.key":               "private-session",
		"etc/tproxy-server/profiles.json":              `{"profiles":[{"secret":"private-relay"}]}`,
		"etc/onyx-panel-xray/config.json":              `{"inbounds":[]}`,
		"var/lib/onyx-panel/backups/old.tar.gz":        "private backup bytes",
		"etc/onyx-panel/openflux/encryption-key":       "private-openflux-key",
		"etc/onyx-panel/awg/client.conf":               "private-awg-key",
		"var/lib/onyx-panel/cloud-backup.json":         `{"token":"private-cloud-key"}`,
		"var/lib/onyx-panel-update/notifications.json": `{"items":[]}`,
		"etc/systemd/system/onyx-user-example.service": "[Service]",
	}
	for p, s := range files {
		path := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}
func TestLegacyInspectionRedactsAndLocksProduction(t *testing.T) {
	root := legacyFixture(t)
	r, err := InspectLegacy(root)
	if err != nil || r.Version != "3.1.5" || r.FilesPresent != r.FilesRequired || !r.DomainPresent || !r.PanelAddressPresent || !r.BackupsPresent || r.ReadyForMigration || len(r.Issues) > 0 {
		t.Fatal(r, err)
	}
	raw, _ := json.Marshal(r)
	for _, value := range []string{"private.example", "/private-panel-abcdef", "private client", "private-hash", "private-token", "private-sub", "private-session", "private-awg-key", "old.tar.gz"} {
		if strings.Contains(string(raw), value) {
			t.Fatal("secret leaked")
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/onyx-panel/users.json"), []byte(`{"broken-private-token"`), 0600); err != nil {
		t.Fatal(err)
	}
	r, err = InspectLegacy(root)
	raw, _ = json.Marshal(r)
	if err != nil || len(r.Issues) == 0 || strings.Contains(string(raw), "broken-private-token") {
		t.Fatal(r, err)
	}
}
func TestLegacySnapshotRestoreAndTamper(t *testing.T) {
	root := legacyFixture(t)
	ctx := context.Background()
	dir := t.TempDir()
	backup := filepath.Join(dir, "backup")
	if err := SnapshotLegacyFixture(ctx, root, backup); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(backup)
	if err != nil || fi.Mode().Perm() != 0700 {
		t.Fatal("snapshot privacy", err)
	}
	restored := filepath.Join(dir, "restored")
	if err := RestoreLegacyFixture(ctx, backup, restored); err != nil {
		t.Fatal(err)
	}
	index, err := loadSnapshot(backup)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range index.Entries {
		if entry.Directory {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, entry.Path))
		if err != nil {
			t.Fatal(err)
		}
		ensureContent(t, filepath.Join(restored, entry.Path), string(b))
		fi, err := os.Stat(filepath.Join(restored, entry.Path))
		if err != nil || uint32(fi.Mode().Perm()) != entry.Mode {
			t.Fatal("mode mismatch")
		}
	}
	if err := RestoreLegacyFixture(ctx, backup, restored); err == nil {
		t.Fatal("restore overwrote existing tree")
	}
	if err := os.WriteFile(filepath.Join(backup, "state/etc/onyx-panel/users.json"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreLegacyFixture(ctx, backup, filepath.Join(dir, "badrestore")); err == nil {
		t.Fatal("tampered snapshot restored")
	}
	// Never touched original client data.
	ensureContent(t, filepath.Join(root, "etc/onyx-panel/primary-secret"), "secret-primary")
}
