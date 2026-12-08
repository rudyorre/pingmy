package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rudyorre/pingmy/internal/codes"
)

func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	code := fn()
	_ = w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return code, buf.String()
}

func TestCLIInitKeysAndAdvertiseDryRun(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")

	code, _ := captureStdout(t, func() int {
		return run([]string{"init", "--secret", secret})
	})
	if code != 0 {
		t.Fatalf("init exit = %d", code)
	}

	code, out := captureStdout(t, func() int {
		return run([]string{"keys", "--secret", secret, "--bucket", "500", "--json"})
	})
	if code != 0 {
		t.Fatalf("keys exit = %d", code)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err != nil {
		t.Fatalf("keys JSON parse: %v\n%s", err, out)
	}
	if len(rows) != len(codes.All()) {
		t.Fatalf("got %d rows, want %d", len(rows), len(codes.All()))
	}

	code, out = captureStdout(t, func() int {
		return run([]string{"advertise", "TEST_PING", "--secret", secret, "--bucket", "500", "--dry-run"})
	})
	if code != 0 {
		t.Fatalf("advertise --dry-run exit = %d", code)
	}
	if !strings.Contains(out, "0x2005  LE Set Random Address") || !strings.Contains(out, "0x2008  LE Set Advertising Data") {
		t.Fatalf("unexpected dry-run output:\n%s", out)
	}
}
