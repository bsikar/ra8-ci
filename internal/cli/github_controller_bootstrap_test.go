// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode/utf16"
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

func TestWriteTempCatalogFileStagesLargeManifestPrivately(t *testing.T) {
	manifest := bytes.Repeat([]byte(`{"task":"x"}`), 3000)
	path, err := writeTempCatalogFile(manifest)
	if err != nil {
		t.Fatalf("writeTempCatalogFile() error = %v", err)
	}
	defer func() { _ = os.Remove(path) }()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%q) error = %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("staged catalog permissions = %o, want 0600", perm)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", path, err)
	}
	if !bytes.Equal(got, manifest) {
		t.Fatalf("staged catalog bytes mismatch: got %d, want %d", len(got), len(manifest))
	}
}

func TestBuildPowerShellRemoteCommandSilencesProgress(t *testing.T) {
	cmd := buildPowerShellRemoteCommand("Write-Output 'ok'")
	const prefix = "powershell -NoProfile -NonInteractive -EncodedCommand "
	if !strings.HasPrefix(cmd, prefix) {
		t.Fatalf("unexpected remote command prefix: %q", cmd)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(cmd, prefix))
	if err != nil {
		t.Fatalf("decode EncodedCommand: %v", err)
	}
	if len(raw)%2 != 0 {
		t.Fatalf("UTF-16LE payload has odd length %d", len(raw))
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	decoded := string(utf16.Decode(units))
	if !strings.HasPrefix(decoded, "$ProgressPreference = 'SilentlyContinue'\n") {
		t.Fatalf("missing $ProgressPreference prefix in %q", decoded)
	}
	if !strings.Contains(decoded, "Write-Output 'ok'") {
		t.Fatalf("missing script body in %q", decoded)
	}
}
