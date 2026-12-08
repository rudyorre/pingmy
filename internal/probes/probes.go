// Package probes runs local connectivity and service checks for the home-server agent.
package probes

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/rudyorre/pingmy/internal/codes"
)

// DefaultWANTargets are direct IP TCP probes (no DNS dependency).
var DefaultWANTargets = []string{"1.1.1.1:443", "8.8.8.8:443"}

// Config controls which local probes `pingmy agent` runs on each tick.
type Config struct {
	Router         string   // empty => auto-detect default gateway from /proc/net/route
	WANTargets     []string // host:port list; any success means WAN is up
	CheckTailscale bool
	VMTarget       string // optional host:port TCP probe for a KVM guest
	VMName         string // optional libvirt VM name for `virsh domstate`
	HeartbeatURL   string // optional HTTP URL pinged while healthy
	Timeout        time.Duration
}

// Runner holds probe functions so tests can inject deterministic fakes.
type Runner struct {
	DetectGateway func() string
	TCP           func(ctx context.Context, addr string) bool
	Ping          func(ctx context.Context, host string) bool
	Tailscale     func(ctx context.Context) bool
	VirshVM       func(ctx context.Context, name string) bool
}

// DefaultRunner returns a Runner backed by real OS/network probes.
func DefaultRunner() Runner {
	return Runner{
		DetectGateway: func() string { return DetectDefaultGateway("/proc/net/route") },
		TCP:           ProbeTCP,
		Ping:          ProbePing,
		Tailscale:     ProbeTailscale,
		VirshVM:       ProbeVirshVM,
	}
}

// NormalizeHostPort parses `host:port` (or bare `host` using defaultPort) and validates it.
func NormalizeHostPort(spec string, defaultPort int) (string, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", fmt.Errorf("host:port cannot be empty")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		// Bare host (no port): validate defaultPort and join.
		if strings.Contains(s, ":") && !strings.HasPrefix(s, "[") {
			// Could be bare IPv6 or malformed host:port; try bracketing only if valid IP.
			if ip := net.ParseIP(s); ip == nil {
				return "", fmt.Errorf("invalid host:port %q", spec)
			}
		}
		host = strings.Trim(s, "[]")
		if host == "" || defaultPort < 1 || defaultPort > 65535 {
			return "", fmt.Errorf("invalid host:port %q", spec)
		}
		return net.JoinHostPort(host, strconv.Itoa(defaultPort)), nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || host == "" || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid host:port %q", spec)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// DetectDefaultGateway parses the IPv4 default gateway from Linux /proc/net/route.
func DetectDefaultGateway(routePath string) string {
	f, err := os.Open(routePath)
	if err != nil {
		return ""
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		cols := strings.Fields(sc.Text())
		if len(cols) < 4 {
			continue
		}
		if cols[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(cols[3], 16, 32)
		if err != nil || (flags&0x2) == 0 { // RTF_GATEWAY
			continue
		}
		gwVal, err := strconv.ParseUint(cols[2], 16, 32)
		if err != nil {
			continue
		}
		var ip [4]byte
		binary.LittleEndian.PutUint32(ip[:], uint32(gwVal))
		return net.IP(ip[:]).String()
	}
	return ""
}

// ProbeTCP returns true if a TCP connection succeeds before ctx expires.
func ProbeTCP(ctx context.Context, addr string) bool {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// ProbePing returns true if one ICMP echo reply returns from host.
func ProbePing(ctx context.Context, host string) bool {
	waitSec := 2
	if dl, ok := ctx.Deadline(); ok {
		if secs := int(time.Until(dl).Seconds()); secs >= 1 {
			waitSec = secs
		}
	}
	cmd := exec.CommandContext(ctx, "ping", "-c", "1", "-W", strconv.Itoa(waitSec), host)
	return cmd.Run() == nil
}

// ProbeTailscale returns true if `tailscale status --json` reports BackendState == "Running".
func ProbeTailscale(ctx context.Context) bool {
	out, err := exec.CommandContext(ctx, "tailscale", "status", "--json").Output()
	if err != nil {
		return false
	}
	var st struct {
		BackendState string `json:"BackendState"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return false
	}
	return st.BackendState == "Running"
}

// ProbeVirshVM returns true if `virsh domstate <name>` reports "running".
func ProbeVirshVM(ctx context.Context, name string) bool {
	out, err := exec.CommandContext(ctx, "virsh", "domstate", name).Output()
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(string(out)), "running")
}

// SendHeartbeat sends a best-effort HTTP GET heartbeat (Healthchecks.io / Uptime Kuma compatible).
func SendHeartbeat(ctx context.Context, rawURL string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, rawURL, nil)
	if err != nil {
		log.Printf("heartbeat invalid URL %q: %v", rawURL, err)
		return false
	}
	req.Header.Set("User-Agent", "pingmy/0.1")
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		log.Printf("heartbeat failed (%s): %v", rawURL, err)
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

// Evaluate runs probes in root-cause order and returns the highest-priority failure (or ok=false when healthy).
func (r Runner) Evaluate(ctx context.Context, cfg Config) (codes.StatusCode, bool) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	targets := cfg.WANTargets
	if len(targets) == 0 {
		targets = DefaultWANTargets
	}

	wanOK := false
	for _, target := range targets {
		pctx, cancel := context.WithTimeout(ctx, timeout)
		ok := r.TCP(pctx, target)
		cancel()
		if ok {
			wanOK = true
			break
		}
	}
	if !wanOK {
		router := cfg.Router
		if router == "" {
			router = r.DetectGateway()
		}
		if router == "" {
			return codes.RouterDown, true
		}
		pctx, cancel := context.WithTimeout(ctx, timeout)
		routerOK := r.Ping(pctx, router)
		cancel()
		if !routerOK {
			return codes.RouterDown, true
		}
		return codes.ISPDown, true
	}

	if cfg.CheckTailscale {
		pctx, cancel := context.WithTimeout(ctx, timeout)
		tsOK := r.Tailscale(pctx)
		cancel()
		if !tsOK {
			return codes.TailscaleDown, true
		}
	}

	if cfg.VMName != "" {
		pctx, cancel := context.WithTimeout(ctx, timeout)
		vmOK := r.VirshVM(pctx, cfg.VMName)
		cancel()
		if !vmOK {
			return codes.VMDown, true
		}
	}

	if cfg.VMTarget != "" {
		pctx, cancel := context.WithTimeout(ctx, timeout)
		vmOK := r.TCP(pctx, cfg.VMTarget)
		cancel()
		if !vmOK {
			return codes.VMDown, true
		}
	}

	return 0, false
}
