// Package hci broadcasts Apple Offline Finding BLE advertisements directly over
// Linux raw Bluetooth HCI sockets using standard Bluetooth 4.0+ LE commands.
package hci

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"time"

	"github.com/rudyorre/pingmy/internal/keys"
)

const (
	hciCommandPkt uint8 = 0x01
	hciEventPkt   uint8 = 0x04

	evtCmdComplete uint8 = 0x0E
	evtCmdStatus   uint8 = 0x0F

	ogfLECtl uint16 = 0x08

	ocfLESetRandomAddress         uint16 = 0x0005
	ocfLESetAdvertisingParameters uint16 = 0x0006
	ocfLESetAdvertisingData       uint16 = 0x0008
	ocfLESetAdvertisingEnable     uint16 = 0x000A

	hciErrCommandDisallowed uint8 = 0x0C

	minIntervalUnits uint16 = 0x00A0 // 100ms in 0.625ms units (ADV_NONCONN_IND spec min)
	maxIntervalUnits uint16 = 0x4000 // 10.24s in 0.625ms units
)

// Command represents one Bluetooth HCI command packet.
type Command struct {
	Name            string
	OGF             uint16
	OCF             uint16
	Params          []byte
	AllowDisallowed bool
}

// Opcode packs OGF and OCF into a 16-bit HCI opcode.
func (c Command) Opcode() uint16 {
	return (c.OGF << 10) | c.OCF
}

// Packet returns the wire-encoded HCI command packet (type + LE opcode + len + params).
func (c Command) Packet() ([]byte, error) {
	if len(c.Params) > 255 {
		return nil, fmt.Errorf("hci params too long (%d > 255)", len(c.Params))
	}
	pkt := make([]byte, 4+len(c.Params))
	pkt[0] = hciCommandPkt
	binary.LittleEndian.PutUint16(pkt[1:3], c.Opcode())
	pkt[3] = uint8(len(c.Params))
	copy(pkt[4:], c.Params)
	return pkt, nil
}

// IntervalMSToUnits converts milliseconds to Bluetooth 0.625ms advertising units (clamped).
func IntervalMSToUnits(intervalMS int) uint16 {
	u := int(math.Round(float64(intervalMS) / 0.625))
	if u < int(minIntervalUnits) {
		return minIntervalUnits
	}
	if u > int(maxIntervalUnits) {
		return maxIntervalUnits
	}
	return uint16(u)
}

// BuildAdvertiseSequence builds the standard Bluetooth 4.0+ LE HCI command sequence
// for broadcasting a Find My Offline Finding key (works across Intel, Realtek, Broadcom, USB).
func BuildAdvertiseSequence(key keys.DerivedKey, intervalMS int, status, hint uint8) []Command {
	units := IntervalMSToUnits(intervalMS)
	macBE := key.MACBytes()
	macLE := []byte{macBE[5], macBE[4], macBE[3], macBE[2], macBE[1], macBE[0]}
	advPayload := key.BLEAdvPayload(status, hint)

	// LE Set Advertising Parameters (15 bytes):
	// min_int, max_int, ADV_NONCONN_IND (0x03), Own_Addr=Random (0x01),
	// Peer_Addr_Type=0, Peer_Addr=00*6, Channel_Map=0x07 (ch 37/38/39), Filter=0
	var advParams [15]byte
	binary.LittleEndian.PutUint16(advParams[0:2], units)
	binary.LittleEndian.PutUint16(advParams[2:4], units)
	advParams[4] = 0x03
	advParams[5] = 0x01
	advParams[13] = 0x07

	var advData [32]byte
	advData[0] = uint8(len(advPayload))
	copy(advData[1:], advPayload[:])

	return []Command{
		{
			Name:            "LE Set Advertising Enable (disable)",
			OGF:             ogfLECtl,
			OCF:             ocfLESetAdvertisingEnable,
			Params:          []byte{0x00},
			AllowDisallowed: true,
		},
		{
			Name:   "LE Set Random Address",
			OGF:    ogfLECtl,
			OCF:    ocfLESetRandomAddress,
			Params: macLE,
		},
		{
			Name:   "LE Set Advertising Parameters",
			OGF:    ogfLECtl,
			OCF:    ocfLESetAdvertisingParameters,
			Params: advParams[:],
		},
		{
			Name:   "LE Set Advertising Data",
			OGF:    ogfLECtl,
			OCF:    ocfLESetAdvertisingData,
			Params: advData[:],
		},
		{
			Name:   "LE Set Advertising Enable (enable)",
			OGF:    ogfLECtl,
			OCF:    ocfLESetAdvertisingEnable,
			Params: []byte{0x01},
		},
	}
}

// BuildStopCommand builds the HCI command to stop BLE advertising.
func BuildStopCommand() Command {
	return Command{
		Name:            "LE Set Advertising Enable (disable)",
		OGF:             ogfLECtl,
		OCF:             ocfLESetAdvertisingEnable,
		Params:          []byte{0x00},
		AllowDisallowed: true,
	}
}

// Broadcaster abstracts BLE advertisement control for the agent and tests.
type Broadcaster interface {
	Start(key keys.DerivedKey) error
	Stop() error
	Close() error
}

// RawSocket is the minimal HCI transport interface used by HCIBroadcaster.
type RawSocket interface {
	SetFilter(opcode uint16) error
	WritePacket(pkt []byte) error
	ReadPacket(timeout time.Duration) ([]byte, error)
	Close() error
}

// HCIBroadcaster sends Apple Offline Finding BLE frames over a raw Linux HCI socket.
type HCIBroadcaster struct {
	DevID      int
	IntervalMS int
	Timeout    time.Duration

	sock      RawSocket
	ownsSock  bool
	ActiveKey *keys.DerivedKey
}

// NewHCIBroadcaster creates a broadcaster bound lazily to Linux adapter hci<devID>.
func NewHCIBroadcaster(devID, intervalMS int) *HCIBroadcaster {
	return &HCIBroadcaster{
		DevID:      devID,
		IntervalMS: intervalMS,
		Timeout:    2 * time.Second,
		ownsSock:   true,
	}
}

// NewHCIBroadcasterWithSocket constructs a broadcaster backed by a custom/mock RawSocket.
func NewHCIBroadcasterWithSocket(sock RawSocket, intervalMS int) *HCIBroadcaster {
	return &HCIBroadcaster{
		IntervalMS: intervalMS,
		Timeout:    2 * time.Second,
		sock:       sock,
		ownsSock:   false,
	}
}

func (b *HCIBroadcaster) ensureSocket() (RawSocket, error) {
	if b.sock != nil {
		return b.sock, nil
	}
	s, err := openPlatformSocket(b.DevID)
	if err != nil {
		return nil, err
	}
	b.sock = s
	return s, nil
}

// SendCommand transmits a single HCI command and waits for its Command Complete/Status reply.
func (b *HCIBroadcaster) SendCommand(cmd Command) (uint8, error) {
	sock, err := b.ensureSocket()
	if err != nil {
		return 0, err
	}
	pkt, err := cmd.Packet()
	if err != nil {
		return 0, err
	}
	if err := sock.SetFilter(cmd.Opcode()); err != nil {
		return 0, fmt.Errorf("set HCI filter: %w", err)
	}
	if err := sock.WritePacket(pkt); err != nil {
		return 0, fmt.Errorf("write HCI command %q: %w", cmd.Name, err)
	}

	timeout := b.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)

	var status uint8
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return 0, fmt.Errorf("timed out waiting for HCI reply to %s (0x%04x)", cmd.Name, cmd.Opcode())
		}
		reply, err := sock.ReadPacket(rem)
		if err != nil {
			if errors.Is(err, errReadTimeout) {
				return 0, fmt.Errorf("timed out waiting for HCI reply to %s (0x%04x)", cmd.Name, cmd.Opcode())
			}
			return 0, fmt.Errorf("read HCI reply for %q: %w", cmd.Name, err)
		}
		if len(reply) < 7 || reply[0] != hciEventPkt {
			continue
		}
		switch reply[1] {
		case evtCmdComplete:
			if binary.LittleEndian.Uint16(reply[4:6]) == cmd.Opcode() {
				status = reply[6]
				goto done
			}
		case evtCmdStatus:
			if binary.LittleEndian.Uint16(reply[5:7]) == cmd.Opcode() {
				status = reply[3]
				goto done
			}
		}
	}

done:
	if status != 0x00 && !(cmd.AllowDisallowed && status == hciErrCommandDisallowed) {
		return status, fmt.Errorf(
			"HCI command %q (0x%04x) failed with status 0x%02x (if bluetoothd is running, stop it first: `systemctl stop bluetooth`)",
			cmd.Name, cmd.Opcode(), status,
		)
	}
	return status, nil
}

func (b *HCIBroadcaster) Start(key keys.DerivedKey) error {
	for _, cmd := range BuildAdvertiseSequence(key, b.IntervalMS, 0x00, 0x00) {
		if _, err := b.SendCommand(cmd); err != nil {
			return err
		}
	}
	k := key
	b.ActiveKey = &k
	log.Printf("BLE advertising %s (bucket=%d mac=%s hci=%d)", key.Code, key.Bucket, key.MACAddress(), b.DevID)
	return nil
}

func (b *HCIBroadcaster) Stop() error {
	if _, err := b.SendCommand(BuildStopCommand()); err != nil {
		return err
	}
	if b.ActiveKey != nil {
		log.Printf("Stopped BLE advertising (%s)", b.ActiveKey.Code)
		b.ActiveKey = nil
	}
	return nil
}

func (b *HCIBroadcaster) Close() error {
	if b.sock != nil && b.ownsSock {
		err := b.sock.Close()
		b.sock = nil
		return err
	}
	return nil
}

var errReadTimeout = errors.New("hci read timeout")

// DryRunBroadcaster logs BLE state transitions without touching Bluetooth hardware.
type DryRunBroadcaster struct {
	IntervalMS int
	ActiveKey  *keys.DerivedKey
}

func (d *DryRunBroadcaster) Start(key keys.DerivedKey) error {
	k := key
	d.ActiveKey = &k
	adv := key.BLEAdvPayload(0, 0)
	log.Printf("[dry-run] START BLE %s (bucket=%d mac=%s adv=%s)",
		key.Code, key.Bucket, key.MACAddress(), hex.EncodeToString(adv[:]))
	return nil
}

func (d *DryRunBroadcaster) Stop() error {
	if d.ActiveKey != nil {
		log.Printf("[dry-run] STOP BLE (%s)", d.ActiveKey.Code)
		d.ActiveKey = nil
	}
	return nil
}

func (d *DryRunBroadcaster) Close() error { return nil }
