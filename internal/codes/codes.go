// Package codes defines the 1-byte outage and self-test codebook shared between
// the home-server broadcaster and external Find My watcher.
package codes

import (
	"fmt"
	"strconv"
	"strings"
)

// StatusCode is a 1-byte diagnostic code encoded as a derived Find My key.
type StatusCode uint8

const (
	ISPDown       StatusCode = 0x01
	RouterDown    StatusCode = 0x02
	TailscaleDown StatusCode = 0x03
	VMDown        StatusCode = 0x04
	TestPing      StatusCode = 0xFE
)

// All returns every defined status code in canonical order.
func All() []StatusCode {
	return []StatusCode{
		ISPDown,
		RouterDown,
		TailscaleDown,
		VMDown,
		TestPing,
	}
}

func (c StatusCode) String() string {
	switch c {
	case ISPDown:
		return "ISP_DOWN"
	case RouterDown:
		return "ROUTER_DOWN"
	case TailscaleDown:
		return "TAILSCALE_DOWN"
	case VMDown:
		return "VM_DOWN"
	case TestPing:
		return "TEST_PING"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", uint8(c))
	}
}

// Summary returns a human-readable explanation of the outage condition.
func (c StatusCode) Summary() string {
	switch c {
	case ISPDown:
		return "Server alive; home ISP/WAN unreachable"
	case RouterDown:
		return "Server alive; local router/gateway unreachable"
	case TailscaleDown:
		return "Server & WAN alive; Tailscale disconnected"
	case VMDown:
		return "Physical host alive; target VM unreachable"
	case TestPing:
		return "Manual or scheduled end-to-end BLE self-test"
	default:
		return "Unknown status code"
	}
}

// Parse resolves a status code by name (case-insensitive, `-` or `_`) or integer/hex value.
func Parse(raw string) (StatusCode, error) {
	s := strings.TrimSpace(raw)
	norm := strings.ReplaceAll(strings.ToUpper(s), "-", "_")
	for _, c := range All() {
		if c.String() == norm {
			return c, nil
		}
	}
	v, err := strconv.ParseUint(s, 0, 8)
	if err == nil {
		for _, c := range All() {
			if uint8(c) == uint8(v) {
				return c, nil
			}
		}
	}
	names := make([]string, 0, len(All()))
	for _, c := range All() {
		names = append(names, c.String())
	}
	return 0, fmt.Errorf("unknown status code %q (expected one of: %s)", raw, strings.Join(names, ", "))
}
