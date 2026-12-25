// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hilpolicy

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDeclaredTimeoutRejectsOversizedConfig(t *testing.T) {
	root := t.TempDir()
	appDir := filepath.Join(root, "examples", "ek_ra8d2", "hw_validated", "hil", "blink")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	oversized := append([]byte("HIL_TIMEOUT_S=30\n"), bytes.Repeat([]byte("# pad\n"), 20000)...)
	if err := os.WriteFile(filepath.Join(appDir, "hil.conf"), oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := declaredTimeout(root, "blink"); err == nil {
		t.Fatal("expected oversized hil.conf to be rejected")
	}

	if err := os.WriteFile(filepath.Join(appDir, "hil.conf"), []byte("HIL_TIMEOUT_S=45\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sec, found, err := declaredTimeout(root, "blink")
	if err != nil || !found || sec != 45 {
		t.Fatalf("declaredTimeout valid = (%d, %v, %v), want (45, true, nil)", sec, found, err)
	}
}
