package probes

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/rudyorre/pingmy/internal/codes"
)

func TestDetectDefaultGateway(t *testing.T) {
	route := filepath.Join(t.TempDir(), "route")
	content := "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n" +
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
	if err := os.WriteFile(route, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if gw := DetectDefaultGateway(route); gw != "192.168.1.1" {
		t.Fatalf("DetectDefaultGateway = %q, want 192.168.1.1", gw)
	}
}

func TestNormalizeHostPort(t *testing.T) {
	if got, err := NormalizeHostPort("1.1.1.1:443", 443); err != nil || got != "1.1.1.1:443" {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := NormalizeHostPort("192.168.122.10", 22); err != nil || got != "192.168.122.10:22" {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := NormalizeHostPort("[::1]:2222", 22); err != nil || got != "[::1]:2222" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := NormalizeHostPort("1.1.1.1:99999", 443); err == nil {
		t.Fatal("expected error for invalid port")
	}
}

func TestEvaluatePrecedence(t *testing.T) {
	cfg := Config{
		Router:         "192.168.1.1",
		CheckTailscale: true,
		VMTarget:       "192.168.122.10:22",
	}

	var wanOK, routerOK, tsOK, vmOK bool
	r := Runner{
		DetectGateway: func() string { return "192.168.1.1" },
		TCP: func(_ context.Context, addr string) bool {
			if addr == "192.168.122.10:22" {
				return vmOK
			}
			return wanOK
		},
		Ping:      func(_ context.Context, _ string) bool { return routerOK },
		Tailscale: func(_ context.Context) bool { return tsOK },
		VirshVM:   func(_ context.Context, _ string) bool { return true },
	}

	ctx := context.Background()
	if c, failed := r.Evaluate(ctx, cfg); !failed || c != codes.RouterDown {
		t.Fatalf("want ROUTER_DOWN, got %v (failed=%v)", c, failed)
	}
	routerOK = true
	if c, failed := r.Evaluate(ctx, cfg); !failed || c != codes.ISPDown {
		t.Fatalf("want ISP_DOWN, got %v (failed=%v)", c, failed)
	}
	wanOK = true
	if c, failed := r.Evaluate(ctx, cfg); !failed || c != codes.TailscaleDown {
		t.Fatalf("want TAILSCALE_DOWN, got %v (failed=%v)", c, failed)
	}
	tsOK = true
	if c, failed := r.Evaluate(ctx, cfg); !failed || c != codes.VMDown {
		t.Fatalf("want VM_DOWN, got %v (failed=%v)", c, failed)
	}
	vmOK = true
	if c, failed := r.Evaluate(ctx, cfg); failed {
		t.Fatalf("want healthy, got %v", c)
	}
}
