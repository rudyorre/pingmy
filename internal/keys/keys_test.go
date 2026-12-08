package keys

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rudyorre/pingmy/internal/codes"
)

func TestParseCode(t *testing.T) {
	if c, err := codes.Parse("isp_down"); err != nil || c != codes.ISPDown {
		t.Fatalf("Parse(isp_down) = %v, %v", c, err)
	}
	if c, err := codes.Parse("ISP-DOWN"); err != nil || c != codes.ISPDown {
		t.Fatalf("Parse(ISP-DOWN) = %v, %v", c, err)
	}
	if c, err := codes.Parse("0xfe"); err != nil || c != codes.TestPing {
		t.Fatalf("Parse(0xfe) = %v, %v", c, err)
	}
	if c, err := codes.Parse("4"); err != nil || c != codes.VMDown {
		t.Fatalf("Parse(4) = %v, %v", c, err)
	}
	if _, err := codes.Parse("NOPE"); err == nil {
		t.Fatal("expected error for invalid code name")
	}
	if _, err := codes.Parse("0x99"); err == nil {
		t.Fatal("expected error for unknown hex code")
	}
}

func TestDeriveDeterministicAndOverTheAirReconstruction(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	k1, err := DeriveKey(secret, 1000, codes.ISPDown)
	if err != nil {
		t.Fatal(err)
	}
	k1Again, err := DeriveKey(secret, 1000, codes.ISPDown)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := DeriveKey(secret, 1000, codes.RouterDown)
	if err != nil {
		t.Fatal(err)
	}
	k3, err := DeriveKey(secret, 1001, codes.ISPDown)
	if err != nil {
		t.Fatal(err)
	}

	if k1 != k1Again {
		t.Fatal("DeriveKey not deterministic")
	}
	if k1.AdvKeyBytes == k2.AdvKeyBytes {
		t.Fatal("different codes collided")
	}
	if k1.AdvKeyBytes == k3.AdvKeyBytes {
		t.Fatal("different buckets collided")
	}

	book, err := DeriveCodebook(secret, 1000, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, dk := range book {
		mac := dk.MACBytes()
		adv := dk.BLEAdvPayload(0, 0)
		if mac[0]&0xC0 != 0xC0 {
			t.Fatalf("MAC top 2 bits not set to 11: %02X", mac[0])
		}
		wantPrefix := []byte{0x1E, 0xFF, 0x4C, 0x00, 0x12, 0x19}
		if !bytes.Equal(adv[:6], wantPrefix) {
			t.Fatalf("adv prefix = %x, want %x", adv[:6], wantPrefix)
		}
		// Reconstruct the exact 28-byte P-224 x-coordinate as a bystander iPhone does.
		var reconstructed [28]byte
		reconstructed[0] = (mac[0] & 0x3F) | ((adv[29] & 0x03) << 6)
		copy(reconstructed[1:6], mac[1:6])
		copy(reconstructed[6:28], adv[7:29])
		if reconstructed != dk.AdvKeyBytes {
			t.Fatalf("reconstructed pubkey mismatch for %s", dk.Code)
		}
	}
}

func TestBucketForTime(t *testing.T) {
	if b, err := BucketForTime(time.Unix(0, 0), 21600); err != nil || b != 0 {
		t.Fatalf("got %d, %v", b, err)
	}
	if b, err := BucketForTime(time.Unix(21599, 0), 21600); err != nil || b != 0 {
		t.Fatalf("got %d, %v", b, err)
	}
	if b, err := BucketForTime(time.Unix(21600, 0), 21600); err != nil || b != 1 {
		t.Fatalf("got %d, %v", b, err)
	}
	if _, err := BucketForTime(time.Unix(100, 0), 0); err == nil {
		t.Fatal("expected error for bucketSeconds=0")
	}
}

func TestSecretFilePermissionsAndEnv(t *testing.T) {
	t.Setenv("PINGMY_SECRET", "")
	tmp := t.TempDir()
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(tmp, "cfg", "secret")
	if _, err := WriteSecretFile(path, secret, false); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("secret perm = %04o, want 0600", perm)
	}

	got, err := LoadSecret(path)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("LoadSecret mismatch: err=%v", err)
	}

	if _, err := WriteSecretFile(path, secret, false); err == nil {
		t.Fatal("expected overwrite refusal when force=false")
	}

	// Refuse group/world-readable secret file.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecret(path); err == nil {
		t.Fatal("expected refusal for 0644 secret file")
	}

	// Existing shared parent directory must keep its permissions (e.g. /tmp or /etc).
	shared := filepath.Join(tmp, "shared")
	if err := os.Mkdir(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	sharedSecret := filepath.Join(shared, "secret")
	if _, err := WriteSecretFile(sharedSecret, secret, false); err != nil {
		t.Fatal(err)
	}
	sInfo, _ := os.Stat(shared)
	if sInfo.Mode().Perm() != 0o755 {
		t.Fatalf("shared dir perm clobbered: got %04o, want 0755", sInfo.Mode().Perm())
	}

	// Env var takes precedence when path is empty.
	t.Setenv("PINGMY_SECRET", base64.StdEncoding.EncodeToString(secret))
	envGot, err := LoadSecret("")
	if err != nil || !bytes.Equal(envGot, secret) {
		t.Fatalf("LoadSecret env mismatch: err=%v", err)
	}
}
