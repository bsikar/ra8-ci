// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestWindowsSetupScriptAndCatalogVerification(t *testing.T) {
	manifest := []byte(`{"tasks":[]}`)
	sum := sha256.Sum256(manifest)
	digest := hex.EncodeToString(sum[:])

	script := windowsSetupScript("2.323.0", "Administrator", digest)
	for _, want := range []string{
		`C:\ProgramData\benchci\tasks.json`,
		digest,
		"2.323.0",
		"BenchCIJITRunner",
		"Administrator",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("windowsSetupScript missing %q", want)
		}
	}

	okOut := fmt.Sprintf("has_path=True;sha=%s;has_digest=True\r\n", digest)
	if err := checkWindowsCatalog(okOut, digest, manifest); err != nil {
		t.Fatalf("valid Windows catalog check failed: %v", err)
	}
	if err := checkWindowsCatalog("has_path=True;sha=0000;has_digest=True", digest, manifest); err == nil {
		t.Fatal("mismatched Windows catalog hash was accepted")
	}
	if err := checkWindowsCatalog("has_path=False;sha=;has_digest=False", "", nil); err != nil {
		t.Fatalf("empty Windows catalog check failed: %v", err)
	}

	a := strings.Repeat("a", 64)
	b := strings.Repeat("b", 64)
	c := strings.Repeat("c", 64)
	g1, g2, g3, err := parseSHA256Lines(a + "\r\n" + b + "\n" + c + "\r\n")
	if err != nil || g1 != a || g2 != b || g3 != c {
		t.Fatalf("parseSHA256Lines = (%q, %q, %q), %v", g1, g2, g3, err)
	}
	if _, _, _, err := parseSHA256Lines(a + "\n" + b); err == nil {
		t.Fatal("short sha256 line count accepted")
	}
}

func TestGuestSetupScriptSymlinksBenchci(t *testing.T) {
	script := guestSetupScript("2.338.2", "ra8ci", "")
	if !strings.Contains(script, "ln -sfn /usr/local/bin/ra8ci /usr/local/bin/benchci") {
		t.Fatalf("guestSetupScript missing /usr/local/bin/benchci symlink:\n%s", script)
	}
}
