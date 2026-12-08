//go:build !linux

package hci

import "errors"

func openPlatformSocket(_ int) (RawSocket, error) {
	return nil, errors.New("raw Bluetooth HCI broadcasting is only supported on Linux (use -dry-run to inspect packets on this OS)")
}
