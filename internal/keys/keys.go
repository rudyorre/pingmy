// Package keys derives deterministic NIST P-224 Find My keys and Apple Offline Finding BLE frames.
package keys

import (
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rudyorre/pingmy/internal/codes"
)

const (
	DefaultBucketSeconds int64 = 6 * 3600 // 6-hour UTC buckets
	secretBytes                = 32
	minSecretBytes             = 16
)

var (
	domainSep = []byte("pingmy:v0:")
	p224Curve = elliptic.P224()
	p224NSub1 = new(big.Int).Sub(p224Curve.Params().N, big.NewInt(1))
	bigOne    = big.NewInt(1)
)

// DerivedKey holds a deterministic SECP224R1 keypair and its Apple Offline Finding fields.
type DerivedKey struct {
	Bucket            uint64
	Code              codes.StatusCode
	PrivateKeyBytes   [28]byte // big-endian SECP224R1 private scalar
	AdvKeyBytes       [28]byte // big-endian public key x-coordinate
	HashedAdvKeyBytes [32]byte // SHA-256(AdvKeyBytes), Apple Find My lookup index
}

func (k DerivedKey) PrivateKeyBase64() string {
	return base64.StdEncoding.EncodeToString(k.PrivateKeyBytes[:])
}

func (k DerivedKey) AdvKeyBase64() string {
	return base64.StdEncoding.EncodeToString(k.AdvKeyBytes[:])
}

func (k DerivedKey) HashedAdvKeyBase64() string {
	return base64.StdEncoding.EncodeToString(k.HashedAdvKeyBytes[:])
}

// MACBytes returns the 6-byte BLE Random Static Address in big-endian display order
// (top two bits forced to 11 per Bluetooth Core Spec).
func (k DerivedKey) MACBytes() [6]byte {
	var mac [6]byte
	mac[0] = k.AdvKeyBytes[0] | 0xC0
	copy(mac[1:], k.AdvKeyBytes[1:6])
	return mac
}

// MACAddress formats MACBytes as standard uppercase colon-separated hex (matches FindMy.py).
func (k DerivedKey) MACAddress() string {
	m := k.MACBytes()
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5])
}

// BLEAdvPayload builds the exact 31-byte Apple Offline Finding BLE Advertising Data payload.
func (k DerivedKey) BLEAdvPayload(status, hint uint8) [31]byte {
	var p [31]byte
	p[0] = 0x1E // AD length: 30 bytes follow
	p[1] = 0xFF // AD type: Manufacturer Specific Data
	p[2] = 0x4C // Apple Inc. Company ID (0x004C little-endian)
	p[3] = 0x00
	p[4] = 0x12 // Apple Offline Finding payload type
	p[5] = 0x19 // Offline Finding payload length (25 bytes follow)
	p[6] = status
	copy(p[7:29], k.AdvKeyBytes[6:28]) // remaining 22 bytes of public key x-coord
	p[29] = k.AdvKeyBytes[0] >> 6      // top 2 bits masked out in Random Static MAC
	p[30] = hint
	return p
}

// BucketForTime computes the coarse UTC bucket index for t.
func BucketForTime(t time.Time, bucketSeconds int64) (uint64, error) {
	if bucketSeconds <= 0 {
		return 0, errors.New("bucket_seconds must be positive")
	}
	unix := t.Unix()
	if unix < 0 {
		return 0, errors.New("timestamp must be non-negative")
	}
	return uint64(unix / bucketSeconds), nil
}

// DeriveKey deterministically derives a valid SECP224R1 Find My keypair for (bucket, code).
func DeriveKey(secret []byte, bucket uint64, code codes.StatusCode) (DerivedKey, error) {
	if len(secret) < minSecretBytes {
		return DerivedKey{}, fmt.Errorf("master secret must be at least %d bytes", minSecretBytes)
	}

	var msg [len("pingmy:v0:") + 9]byte
	copy(msg[:], domainSep)
	binary.BigEndian.PutUint64(msg[len(domainSep):len(domainSep)+8], bucket)
	msg[len(domainSep)+8] = uint8(code)

	mac := hmac.New(sha256.New, secret)
	mac.Write(msg[:])
	digest := mac.Sum(nil)

	// Map uniformly into [1, N-1] so every derived scalar is a valid P-224 private key.
	privInt := new(big.Int).SetBytes(digest)
	privInt.Mod(privInt, p224NSub1)
	privInt.Add(privInt, bigOne)

	var dk DerivedKey
	dk.Bucket = bucket
	dk.Code = code
	privInt.FillBytes(dk.PrivateKeyBytes[:])

	// crypto/ecdh does not implement NIST P-224, so crypto/elliptic.P224 is required.
	pubX, _ := p224Curve.ScalarBaseMult(dk.PrivateKeyBytes[:])
	pubX.FillBytes(dk.AdvKeyBytes[:])
	dk.HashedAdvKeyBytes = sha256.Sum256(dk.AdvKeyBytes[:])
	return dk, nil
}

// DeriveCodebook derives keys for all (or selected) status codes in a single bucket.
func DeriveCodebook(secret []byte, bucket uint64, selected []codes.StatusCode) ([]DerivedKey, error) {
	list := selected
	if len(list) == 0 {
		list = codes.All()
	}
	out := make([]DerivedKey, 0, len(list))
	for _, c := range list {
		dk, err := DeriveKey(secret, bucket, c)
		if err != nil {
			return nil, err
		}
		out = append(out, dk)
	}
	return out, nil
}

// DefaultConfigDir returns ~/.config/pingmy.
func DefaultConfigDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".pingmy"
	}
	return filepath.Join(home, ".config", "pingmy")
}

func DefaultSecretPath() string {
	return filepath.Join(DefaultConfigDir(), "secret")
}

func DefaultAccountPath() string {
	return filepath.Join(DefaultConfigDir(), "account.json")
}

// ExpandPath expands a leading ~/ to the current user's home directory.
func ExpandPath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

// GenerateSecret returns a cryptographically random 32-byte master secret.
func GenerateSecret() ([]byte, error) {
	buf := make([]byte, secretBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// WriteSecretFile writes a base64-encoded master secret with mode 0600.
// Existing parent directories keep their permissions (safe for /tmp or /etc).
func WriteSecretFile(path string, secret []byte, force bool) (string, error) {
	p := ExpandPath(path)
	if !force {
		if _, err := os.Stat(p); err == nil {
			return "", fmt.Errorf("secret already exists at %s (pass -force to overwrite)", p)
		}
	}
	dir := filepath.Dir(p)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
	}

	encoded := base64.StdEncoding.EncodeToString(secret) + "\n"
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(encoded); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return p, nil
}

// LoadSecret loads the master secret from PINGMY_SECRET (when path is empty) or a 0600 file.
func LoadSecret(path string) ([]byte, error) {
	if path == "" {
		if env := strings.TrimSpace(os.Getenv("PINGMY_SECRET")); env != "" {
			raw, err := base64.StdEncoding.DecodeString(env)
			if err != nil {
				return nil, fmt.Errorf("invalid base64 in PINGMY_SECRET: %w", err)
			}
			if len(raw) < minSecretBytes {
				return nil, fmt.Errorf("PINGMY_SECRET must decode to at least %d bytes", minSecretBytes)
			}
			return raw, nil
		}
		path = DefaultSecretPath()
	}

	p := ExpandPath(path)
	info, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("secret file not found at %s (run `pingmy init` or set PINGMY_SECRET)", p)
		}
		return nil, err
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("refusing to read group/world-accessible secret %s (mode %04o; run `chmod 600 %s`)", p, perm, p)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("invalid base64 secret in %s: %w", p, err)
	}
	if len(raw) < minSecretBytes {
		return nil, fmt.Errorf("secret at %s must decode to at least %d bytes", p, minSecretBytes)
	}
	return raw, nil
}
