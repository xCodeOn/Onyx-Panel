package platform

import (
	"context"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

func TestVerifiedXrayIdentityGate(t *testing.T) {
	for _, digest := range []string{"", "wrong", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		if f, e := openVerifiedXrayCore(digest); e == nil {
			f.Close()
			t.Fatal("invalid digest authorized host binary access")
		}
	}
	for _, p := range []*migrate.RuntimePermit{nil, new(migrate.RuntimePermit)} {
		e := LinuxExecutor{Root: "/", AllowHost: true, Permit: p, XrayCoreSHA256: "wrong", XrayDigest: func() (string, error) { t.Fatal("closed gate invoked digest provider"); return "", nil }}
		if _, err := e.Run(context.Background(), Command{Executable: Xray, Args: []string{"api", "statsquery", "--server=127.0.0.1:10085"}}); err == nil {
			t.Fatal("closed gate authorized Xray execution")
		}
	}
}
