package platform

import (
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"testing"
)

func TestCaddyTypedAllowlistMatchesBootstrap(t *testing.T) {
	if Caddy != "/usr/local/bin/caddy" {
		t.Fatal("wrong Caddy executable identity")
	}
	if Caddy != migrate.CaddyCorePath {
		t.Fatal("typed path differs from core pin")
	}
	matched := false
	for _, asset := range migrate.BootstrapCoreAssets("") {
		if asset.Name == "Caddy" {
			matched = asset.TargetPath == Caddy && asset.ArchiveMember == "caddy" && asset.InstallMode == 0755
		}
	}
	if !matched {
		t.Fatal("bootstrap Caddy artifact differs from typed runtime")
	}
	args := []string{"validate", "--config", "/.onyx-system-runtime/.caddy-fixture.conf", "--adapter", "caddyfile"}
	if !allowed("/", Command{Caddy, args}) || allowed("/", Command{"/usr/bin/caddy", args}) || allowed("/", Command{Caddy, []string{"run"}}) {
		t.Fatal("unexpected Caddy execution authority")
	}
}
