package hci

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/rudyorre/pingmy/internal/codes"
	"github.com/rudyorre/pingmy/internal/keys"
)

func cmdComplete(opcode uint16, status uint8) []byte {
	pkt := make([]byte, 7)
	pkt[0] = hciEventPkt
	pkt[1] = evtCmdComplete
	pkt[2] = 4
	pkt[3] = 1
	binary.LittleEndian.PutUint16(pkt[4:6], opcode)
	pkt[6] = status
	return pkt
}

type fakeSocket struct {
	replies [][]byte
	sent    [][]byte
	closed  bool
}

func (f *fakeSocket) SetFilter(_ uint16) error { return nil }
func (f *fakeSocket) WritePacket(pkt []byte) error {
	cp := append([]byte(nil), pkt...)
	f.sent = append(f.sent, cp)
	return nil
}
func (f *fakeSocket) ReadPacket(_ time.Duration) ([]byte, error) {
	if len(f.replies) == 0 {
		return nil, errReadTimeout
	}
	r := f.replies[0]
	f.replies = f.replies[1:]
	return r, nil
}
func (f *fakeSocket) Close() error {
	f.closed = true
	return nil
}

func TestIntervalMSToUnits(t *testing.T) {
	if got := IntervalMSToUnits(2000); got != 3200 {
		t.Fatalf("2000ms -> %d, want 3200", got)
	}
	if got := IntervalMSToUnits(10); got != minIntervalUnits {
		t.Fatalf("10ms -> %d, want %d", got, minIntervalUnits)
	}
	if got := IntervalMSToUnits(99_999); got != maxIntervalUnits {
		t.Fatalf("99999ms -> %d, want %d", got, maxIntervalUnits)
	}
}

func TestBuildAdvertiseSequenceWireFormat(t *testing.T) {
	dk, err := keys.DeriveKey(bytes.Repeat([]byte{0x11}, 32), 42, codes.TestPing)
	if err != nil {
		t.Fatal(err)
	}
	cmds := BuildAdvertiseSequence(dk, 2000, 0, 0)
	wantOps := []uint16{0x200A, 0x2005, 0x2006, 0x2008, 0x200A}
	if len(cmds) != len(wantOps) {
		t.Fatalf("len(cmds) = %d, want %d", len(cmds), len(wantOps))
	}
	for i, op := range wantOps {
		if cmds[i].Opcode() != op {
			t.Fatalf("cmd[%d].Opcode() = 0x%04x, want 0x%04x", i, cmds[i].Opcode(), op)
		}
	}

	// Random Static MAC in little-endian wire order (top two bits set on MSB = last byte).
	mac := dk.MACBytes()
	wantLE := []byte{mac[5], mac[4], mac[3], mac[2], mac[1], mac[0]}
	if !bytes.Equal(cmds[1].Params, wantLE) {
		t.Fatalf("LE MAC = %x, want %x", cmds[1].Params, wantLE)
	}
	if cmds[1].Params[5]&0xC0 != 0xC0 {
		t.Fatalf("MSB top 2 bits not 11: 0x%02x", cmds[1].Params[5])
	}

	// Advertising parameters: 2000ms (3200), ADV_NONCONN_IND (3), Own_Addr=Random (1), ChMap=7.
	p := cmds[2].Params
	if len(p) != 15 {
		t.Fatalf("adv params len = %d, want 15", len(p))
	}
	if binary.LittleEndian.Uint16(p[0:2]) != 3200 || binary.LittleEndian.Uint16(p[2:4]) != 3200 {
		t.Fatalf("interval units mismatch: %x", p[0:4])
	}
	if p[4] != 0x03 || p[5] != 0x01 || p[13] != 0x07 {
		t.Fatalf("adv param flags mismatch: type=%x own=%x ch=%x", p[4], p[5], p[13])
	}

	// Advertising data: 1 length byte (31) + exact 31-byte Apple Offline Finding payload.
	adv := dk.BLEAdvPayload(0, 0)
	if len(cmds[3].Params) != 32 || cmds[3].Params[0] != 31 || !bytes.Equal(cmds[3].Params[1:], adv[:]) {
		t.Fatalf("adv data mismatch: %x", cmds[3].Params)
	}
}

func TestHCIBroadcasterStartStopAndErrors(t *testing.T) {
	dk, _ := keys.DeriveKey(bytes.Repeat([]byte{0x22}, 32), 7, codes.ISPDown)
	sock := &fakeSocket{
		replies: [][]byte{
			// Unrelated HCI event before Command Complete
			{0x04, 0x3E, 0x02, 0x01, 0x00},
			cmdComplete(0x200A, hciErrCommandDisallowed), // allowed on initial disable
			cmdComplete(0x2005, 0x00),
			cmdComplete(0x2006, 0x00),
			cmdComplete(0x2008, 0x00),
			cmdComplete(0x200A, 0x00),
			cmdComplete(0x200A, 0x00), // final Stop()
		},
	}
	bc := NewHCIBroadcasterWithSocket(sock, 2000)
	if err := bc.Start(dk); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if bc.ActiveKey == nil || *bc.ActiveKey != dk || len(sock.sent) != 5 {
		t.Fatalf("unexpected state after Start: sent=%d", len(sock.sent))
	}
	if err := bc.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if bc.ActiveKey != nil || len(sock.sent) != 6 {
		t.Fatalf("unexpected state after Stop: sent=%d", len(sock.sent))
	}

	// Command Disallowed on ENABLE must fail loudly.
	bad := &fakeSocket{
		replies: [][]byte{
			cmdComplete(0x200A, 0x00),
			cmdComplete(0x2005, 0x00),
			cmdComplete(0x2006, 0x00),
			cmdComplete(0x2008, 0x00),
			cmdComplete(0x200A, 0x0C),
		},
	}
	err := NewHCIBroadcasterWithSocket(bad, 2000).Start(dk)
	if err == nil || !strings.Contains(err.Error(), "0x0c") {
		t.Fatalf("expected 0x0c error, got %v", err)
	}
}
