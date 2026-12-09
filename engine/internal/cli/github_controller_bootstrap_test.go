// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestWindowsSetupScriptAndCatalogVerification(t *testing.T) {
	manifest := []byte(`{"tasks":[]}`)
	sum := sha256.Sum256(manifest)
	digest := hex.EncodeToString(sum[:])

	script := windowsSetupScript("2.323.0", "Administrator", digest)
	for _, want := range []string{
		`C:\ProgramData\ra8-ci\tasks.json`,
		digest,
		"2.323.0",
		"RA8CIJITRunner",
		"Administrator",
		"PortableGit-2.55.0.3-64-bit.7z.exe",
		"https://ziglang.org/download/0.17.0/zig-x86_64-windows-0.17.0.zip",
		"b5663f69581dcf391293fbf16c06cb80d81d806545ce618b4d0bab7f0eb8c428",
		"ra8\\mingit\\cmd",
		"ra8\\mingit\\bin",
		"ra8\\mingit\\usr\\bin",
		"AllowDevelopmentWithoutDevLicense",
		"SeCreateSymbolicLinkPrivilege",
		"ra8\\zig",
		"[IO.Compression.ZipFile]::ExtractToDirectory",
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

func TestGuestSetupScriptInstallsBinaryAndAllowsSudo(t *testing.T) {
	script := guestSetupScript("2.338.2", "ra8ci", "")
	if !strings.Contains(script, "install -o root -g root -m 0755 /var/tmp/ra8-ci.bin /usr/local/bin/ra8-ci") {
		t.Fatalf("guestSetupScript missing /usr/local/bin/ra8-ci install:\n%s", script)
	}
	if strings.Contains(script, "NoNewPrivileges=true") {
		t.Fatalf("guestSetupScript must not set NoNewPrivileges=true (blocks sudo unshare in workflows):\n%s", script)
	}
	for _, want := range []string{
		"--default-toolchain 1.89.0",
		"--component rust-docs",
		"--target thumbv8m.main-none-eabihf",
		"rustup target add --toolchain 1.89.0 thumbv8m.main-none-eabihf",
		"test -d /usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/lib/rustlib/thumbv8m.main-none-eabihf",
		"cargo --version | grep -q '^cargo 1\\.89\\.0 '",
		"/usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/bin/rustdoc --version >/dev/null",
		"ln -sf /usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/bin/cargo /usr/local/bin/cargo",
		"ln -sf /usr/local/rustup/toolchains/1.89.0-x86_64-unknown-linux-gnu/bin/rustdoc /usr/local/bin/rustdoc",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("guestSetupScript missing pinned Rust install %q:\n%s", want, script)
		}
	}
}

func TestWindowsClockSyncScriptSetsUTCAndRealTimeIsUniversal(t *testing.T) {
	now := time.Date(2026, 12, 4, 5, 3, 38, 0, time.UTC)
	script := windowsClockSyncScript(now)
	for _, want := range []string{
		"RealTimeIsUniversal",
		"tzutil.exe /s 'UTC'",
		"2026-12-04T05:03:38Z",
		"Set-Date -Date",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("windowsClockSyncScript missing %q:\n%s", want, script)
		}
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

func TestBuildHILUploadSpecIsolatesMainFromDevAndPR(t *testing.T) {
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, []byte("TEST-CA"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	cfg := &controllerHILArtifactUploadCfg{
		ServerURL:           "https://hil.example.test:8445",
		ServerCABundleFile:  caFile,
		AllowedWorkflowRefs: []string{mainRef},
		uploadKey:           key,
	}
	baseVM := store.RunnerVM{
		ID: "0195a3f1-7b4d-7000-8000-000000000501",
		RunnerVMInput: store.RunnerVMInput{
			Repository:    "bsikar/ra8-firmware",
			WorkflowRunID: 48226704809,
			CommitSHA:     strings.Repeat("a", 40),
			WorkflowRef:   mainRef,
		},
	}
	now := time.Now().UTC()
	tok, ca, enabled, err := buildHILUploadSpecForVM(cfg, baseVM, now)
	if err != nil || !enabled || tok == "" || string(ca) != "TEST-CA" {
		t.Fatalf("main ref HIL spec = (tok=%t, ca=%q, enabled=%t, err=%v), want enabled", tok != "", string(ca), enabled, err)
	}

	for _, unprivilegedRef := range []string{
		"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
		"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4322/merge",
		"bsikar/ra8-emulator/.github/workflows/ci.yml@refs/heads/main",
	} {
		vm := baseVM
		vm.WorkflowRef = unprivilegedRef
		tok, ca, enabled, err := buildHILUploadSpecForVM(cfg, vm, now)
		if err != nil || enabled || tok != "" || ca != nil {
			t.Fatalf("ref %q got HIL spec (tok=%t, ca=%t, enabled=%t, err=%v), want disabled", unprivilegedRef, tok != "", ca != nil, enabled, err)
		}
	}

	if cmd := linuxHILScrubCommand(); !strings.Contains(cmd, "/run/ra8-ci-hil") || !strings.Contains(cmd, "/etc/ra8-ci/hil-upload-ca.crt") {
		t.Fatalf("linuxHILScrubCommand() = %q, must scrub token dir and CA cert", cmd)
	}
	env := linuxHILCredentialsEnv("https://hil.example.test:8445/", "bsikar/ra8-firmware")
	for _, want := range []string{
		"RA8_CI_HIL_ARTIFACTS_URL=https://hil.example.test:8445",
		"RA8_CI_HIL_ARTIFACTS_CA_FILE=/etc/ra8-ci/hil-upload-ca.crt",
		"RA8_CI_HIL_ARTIFACTS_TOKEN_FILE=/run/ra8-ci-hil/upload.token",
		"RA8_CI_HIL_ARTIFACTS_REPO=bsikar/ra8-firmware",
	} {
		if !strings.Contains(env, want) {
			t.Fatalf("linuxHILCredentialsEnv() missing %q in %q", want, env)
		}
	}
}
