//go:build linux

package hci

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

const (
	afBluetooth = 31
	btprotoHCI  = 1
	solHCI      = 0
	hciFilter   = 2
	// Linux <net/bluetooth/hci.h>: _IOW('H', 201, int)
	hciDevUp = 0x400448C9
	erfkill  = syscall.Errno(132)
)

type linuxHCISocket struct {
	fd int
}

func openPlatformSocket(devID int) (RawSocket, error) {
	if devID < 0 || devID > 0xFFFF {
		return nil, fmt.Errorf("invalid HCI device index: %d", devID)
	}
	fd, err := syscall.Socket(afBluetooth, syscall.SOCK_RAW, btprotoHCI)
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return nil, fmt.Errorf("permission denied opening raw Bluetooth HCI socket (run as root or grant CAP_NET_RAW + CAP_NET_ADMIN): %w", err)
		}
		return nil, fmt.Errorf("create AF_BLUETOOTH socket: %w", err)
	}

	// Bring adapter UP via HCIDEVUP ioctl (EALREADY means it is already up).
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(hciDevUp), uintptr(devID))
	if errno != 0 && errno != syscall.EALREADY {
		syscall.Close(fd)
		switch errno {
		case syscall.EPERM, syscall.EACCES:
			return nil, fmt.Errorf("permission denied bringing up hci%d (run as root or grant CAP_NET_ADMIN)", devID)
		case syscall.ENODEV:
			return nil, fmt.Errorf("bluetooth adapter hci%d not found (check `/sys/class/bluetooth`)", devID)
		case erfkill:
			return nil, fmt.Errorf("bluetooth adapter hci%d is rfkill-blocked (`rfkill unblock bluetooth`)", devID)
		default:
			return nil, fmt.Errorf("failed to bring up hci%d: %w", devID, errno)
		}
	}

	// struct sockaddr_hci { uint16 hci_family; uint16 hci_dev; uint16 hci_channel; }
	var sa [6]byte
	binary.LittleEndian.PutUint16(sa[0:2], afBluetooth)
	binary.LittleEndian.PutUint16(sa[2:4], uint16(devID))
	binary.LittleEndian.PutUint16(sa[4:6], 0) // HCI_CHANNEL_RAW
	_, _, errno = syscall.Syscall(
		syscall.SYS_BIND,
		uintptr(fd),
		uintptr(unsafe.Pointer(&sa[0])),
		uintptr(len(sa)),
	)
	if errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("bind hci%d: %w", devID, errno)
	}

	return &linuxHCISocket{fd: fd}, nil
}

func (s *linuxHCISocket) SetFilter(opcode uint16) error {
	// Linux struct hci_ufilter (16 bytes): type_mask, event_mask[2], opcode, 2-byte pad.
	var flt [16]byte
	binary.LittleEndian.PutUint32(flt[0:4], 1<<hciEventPkt)
	binary.LittleEndian.PutUint32(flt[4:8], (1<<evtCmdComplete)|(1<<evtCmdStatus))
	binary.LittleEndian.PutUint32(flt[8:12], 0)
	binary.LittleEndian.PutUint16(flt[12:14], opcode)
	_, _, errno := syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(s.fd),
		uintptr(solHCI),
		uintptr(hciFilter),
		uintptr(unsafe.Pointer(&flt[0])),
		uintptr(len(flt)),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func (s *linuxHCISocket) WritePacket(pkt []byte) error {
	n, err := syscall.Write(s.fd, pkt)
	if err != nil {
		return err
	}
	if n != len(pkt) {
		return fmt.Errorf("short HCI write (%d of %d bytes)", n, len(pkt))
	}
	return nil
}

func (s *linuxHCISocket) ReadPacket(timeout time.Duration) ([]byte, error) {
	if timeout < time.Millisecond {
		timeout = time.Millisecond
	}
	tv := syscall.NsecToTimeval(timeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(s.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	buf := make([]byte, 260)
	for {
		n, err := syscall.Read(s.fd, buf)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				return nil, errReadTimeout
			}
			return nil, err
		}
		return buf[:n], nil
	}
}

func (s *linuxHCISocket) Close() error {
	if s.fd < 0 {
		return nil
	}
	err := syscall.Close(s.fd)
	s.fd = -1
	return err
}
