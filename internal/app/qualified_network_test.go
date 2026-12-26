package app

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/diagnostics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestQualifiedNetworkGatePrecedesHostAccess(t *testing.T) {
	for _, permit := range []*migrate.RuntimePermit{nil, new(migrate.RuntimePermit)} {
		called := false
		i := QualifiedNetworkProviderInput{Core: platform.QualifiedCoreInput{Permit: permit, Certificate: "/does-not-exist", CertificateKey: "/dev/zero"}, Base: Config{Root: "/invalid", Domain: "bad", Lifetime: context.Background()}, ProbeDir: "/nonexistent", Resolver: func(context.Context, string) ([]net.IP, error) {
			called = true
			return nil, errors.New("must not resolve")
		}}
		out, e := PrepareQualifiedNetworkProviders(context.Background(), i)
		if !errors.Is(e, migrate.ErrProductionLocked) || out != nil || called {
			t.Fatal("closed gate did not reject before host inputs")
		}
		prober := qualifiedNetworkProbe{Permit: permit, Native: NativeNetworkProber{AllowExternalProbe: true, AllowWARPRegistration: true, Resolver: i.Resolver}}
		if _, e = prober.ProbeNetwork(context.Background(), NetworkProbe{Kind: "warp-register"}); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("network probe gate bypass")
		}
		if _, e = prober.PinNetworkRuntime(context.Background(), NetworkState{}); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("network pinner gate bypass")
		}
		refresh := func() (string, error) { called = true; return "", errors.New("must not refresh digest") }
		tunnel := NativeXrayTunnel{Permit: permit, Binary: "/dev/zero", TempRoot: "/does-not-exist", XrayDigest: refresh}
		if _, e = tunnel.ProbeTunnel(context.Background(), NetworkTunnelRequest{}); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("native tunnel process gate bypass")
		}

		runner := qualifiedDiagnosticsRunner{permit: permit, xrayDigest: strings.Repeat("a", 64), refreshDigest: refresh}
		if _, e = runner.Run(context.Background(), diagnostics.Command{Kind: diagnostics.XrayValidate}); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("diagnostics gate bypass")
		}
		if e = runner.Stream(context.Background(), diagnostics.Command{Kind: diagnostics.LogsFollow, Unit: diagnostics.Xray}, func(string) error { called = true; return nil }); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("logs gate bypass")
		}
		network := qualifiedDiagnosticNetwork{permit: permit, domain: "example.test", prefix: "/panel-test", probe: NativeNetworkProber{Resolver: i.Resolver}}
		if _, e = network.Resolve(context.Background()); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("DNS diagnostic gate bypass")
		}
		if _, e = network.CertExpiry(context.Background()); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("TLS diagnostic gate bypass")
		}
		if _, _, e = network.Health(context.Background()); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("health diagnostic gate bypass")
		}
		if _, e = qualifiedDiagnosticSnapshot(context.Background(), permit, store.Under("/")); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("snapshot gate bypass")
		}
		if called {
			t.Fatal("gate triggered dependency")
		}
	}
}
func TestQualifiedNetworkMetadataPure(t *testing.T) {
	valid := QualifiedNetworkProviderInput{
		Core:       platform.QualifiedCoreInput{XrayPath: "/vless-0123456789abcdef01234567", Certificate: "/etc/onyx-panel-xray/tls/domain.crt", CertificateKey: "/etc/onyx-panel-xray/tls/domain.key", TUICCoreSHA256: strings.Repeat("b", 64), TUICVersion: "sing-box version 1.14.11\nTags: with_quic,with_v2ray_api"},
		Base:       Config{Domain: "example.test", Prefix: "/panel-test", Lifetime: context.Background()},
		XraySHA256: strings.Repeat("a", 64), MTProtoHost: "198.51.100.1", ProbeDir: QualifiedProbeDirectory,
	}
	if e := validateQualifiedNetworkMetadata(valid); e != nil {
		t.Fatal(e)
	}
	variants := []func(*QualifiedNetworkProviderInput){
		func(i *QualifiedNetworkProviderInput) { i.Base.Root = "/tmp" },
		func(i *QualifiedNetworkProviderInput) { i.Base.Lifetime = nil },
		func(i *QualifiedNetworkProviderInput) { i.Base.Domain = "https://evil" },
		func(i *QualifiedNetworkProviderInput) { i.Base.Prefix = "/onyx-sub" },
		func(i *QualifiedNetworkProviderInput) { i.ProbeDir = "/tmp" },
		func(i *QualifiedNetworkProviderInput) { i.Core.XrayPath = "/invalid" },
		func(i *QualifiedNetworkProviderInput) { i.XraySHA256 = "bad" },
		func(i *QualifiedNetworkProviderInput) { i.Core.TUICCoreSHA256 = "bad" },
		func(i *QualifiedNetworkProviderInput) { i.Core.TUICVersion = "Tags: with_quic" },
		func(i *QualifiedNetworkProviderInput) { i.Core.Certificate = "/tmp/cert" },
		func(i *QualifiedNetworkProviderInput) { i.MTProtoHost = "http://bad" },
	}
	for n, change := range variants {
		i := valid
		change(&i)
		if e := validateQualifiedNetworkMetadata(i); e == nil {
			t.Fatalf("invalid qualified metadata accepted: variant %d", n)
		}
	}
}
