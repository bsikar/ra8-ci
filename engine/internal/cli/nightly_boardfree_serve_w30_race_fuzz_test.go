// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestNightlyCommandsDryRunAndValidationW30(t *testing.T) {
	ctx := context.Background()

	if u := nightlyUsage(); !strings.Contains(u, "fuzz") || !strings.Contains(u, "route-check") {
		t.Fatalf("nightlyUsage() = %q, want fuzz and route-check", u)
	}
	if err := nightlyUsageError(); err == nil || !strings.Contains(err.Error(), "usage: ra8-ci nightly") {
		t.Fatalf("nightlyUsageError() = %v", err)
	}

	var buf bytes.Buffer
	if err := nightlyCommand(ctx, nil, &buf); err == nil {
		t.Fatal("nightlyCommand(empty) expected usage error")
	}
	if err := nightlyCommand(ctx, []string{"unknown-sub"}, &buf); err == nil {
		t.Fatal("nightlyCommand(unknown) expected usage error")
	}

	// nightly fuzz validation and --dry-run
	if err := nightlyCommand(ctx, []string{"fuzz"}, &buf); err == nil {
		t.Fatal("nightly fuzz without dirs expected error")
	}
	if err := nightlyCommand(ctx, []string{"fuzz", "--no-such-flag"}, &buf); err == nil {
		t.Fatal("nightly fuzz bad flag expected error")
	}
	buf.Reset()
	fwDir := t.TempDir()
	emuDir := t.TempDir()
	if err := nightlyCommand(ctx, []string{
		"fuzz",
		"--firmware-dir", fwDir,
		"--emulator-dir", emuDir,
		"--corpus-root", t.TempDir(),
		"--duration", "5m",
		"--dry-run",
	}, &buf); err != nil {
		t.Fatalf("nightly fuzz --dry-run: %v", err)
	}
	var fuzzPlan map[string]any
	if err := json.Unmarshal(buf.Bytes(), &fuzzPlan); err != nil {
		t.Fatalf("unmarshal fuzz dry-run JSON: %v", err)
	}
	if dry, _ := fuzzPlan["dry_run"].(bool); !dry {
		t.Fatalf("fuzz plan dry_run = %v, want true", fuzzPlan["dry_run"])
	}

	// nightly triage validation + --dry-run text & json
	if err := nightlyCommand(ctx, []string{"triage"}, &buf); err == nil {
		t.Fatal("nightly triage without args expected error")
	}
	if err := nightlyCommand(ctx, []string{"triage", "--target", "emu", "--log", filepath.Join(t.TempDir(), "missing.log")}, &buf); err == nil {
		t.Fatal("nightly triage missing log expected error")
	}
	crashLog := filepath.Join(t.TempDir(), "crash.log")
	if err := os.WriteFile(crashLog, []byte("thread 123 panic: reached unreachable code\n  at src/cpu.zig:42\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(crash.log): %v", err)
	}
	buf.Reset()
	if err := nightlyCommand(ctx, []string{
		"triage",
		"--target", "ra8-emulator-fuzz",
		"--kind", "emulator",
		"--repo", "bsikar/ra8-emulator",
		"--commit", "0123456789abcdef0123456789abcdef01234567",
		"--run-id", "nightly-w30-1",
		"--log", crashLog,
		"--dry-run",
	}, &buf); err != nil {
		t.Fatalf("nightly triage --dry-run text: %v", err)
	}
	if !strings.Contains(buf.String(), "signature=") {
		t.Fatalf("nightly triage text output = %q, want signature=", buf.String())
	}
	buf.Reset()
	if err := nightlyCommand(ctx, []string{
		"triage",
		"--target", "ra8-emulator-fuzz",
		"--kind", "emulator",
		"--repo", "bsikar/ra8-emulator",
		"--log", crashLog,
		"--dry-run",
		"--json",
	}, &buf); err != nil {
		t.Fatalf("nightly triage --dry-run --json: %v", err)
	}
	var triageOut map[string]any
	if err := json.Unmarshal(buf.Bytes(), &triageOut); err != nil {
		t.Fatalf("unmarshal triage JSON: %v", err)
	}
	if _, ok := triageOut["crash"]; !ok {
		t.Fatalf("triage JSON missing crash key: %v", triageOut)
	}

	// nightly soak validation + --dry-run text & json
	if err := nightlyCommand(ctx, []string{"soak", "--boards", "../invalid-board", "--dry-run"}, &buf); err == nil {
		t.Fatal("nightly soak invalid board ID expected error")
	}
	if err := nightlyCommand(ctx, []string{"soak", "--boards", " , ", "--dry-run"}, &buf); err == nil {
		t.Fatal("nightly soak empty boards expected error")
	}
	buf.Reset()
	if err := nightlyCommand(ctx, []string{"soak", "--boards", "ek-ra8d2,fpb-ra8e1", "--duration", "15m", "--lease-window", "20m", "--dry-run"}, &buf); err != nil {
		t.Fatalf("nightly soak --dry-run text: %v", err)
	}
	if !strings.Contains(buf.String(), "boards=2") {
		t.Fatalf("nightly soak text output = %q, want boards=2", buf.String())
	}
	buf.Reset()
	if err := nightlyCommand(ctx, []string{"soak", "--boards", "fpb-ra4t1", "--dry-run", "--json"}, &buf); err != nil {
		t.Fatalf("nightly soak --dry-run --json: %v", err)
	}
	var soakOut map[string]any
	if err := json.Unmarshal(buf.Bytes(), &soakOut); err != nil {
		t.Fatalf("unmarshal soak JSON: %v", err)
	}
	if dry, _ := soakOut["dry_run"].(bool); !dry {
		t.Fatalf("soak JSON dry_run = %v, want true", soakOut["dry_run"])
	}

	// nightly route-check across primary, proxmox overflow, hyperv overflow, and bad flag.
	if err := nightlyCommand(ctx, []string{"route-check", "--bad-flag"}, &buf); err == nil {
		t.Fatal("nightly route-check bad flag expected error")
	}
	routeCases := [][]string{
		{"route-check", "--provider", "azure", "--daily-spend", "5", "--daily-cap", "25", "--primary-slots", "4"},
		{"route-check", "--provider", "azure", "--daily-spend", "24", "--daily-cap", "25", "--threshold", "80", "--proxmox-slots", "3", "--hyperv-slots", "2"},
		{"route-check", "--provider", "gcp", "--daily-spend", "24", "--daily-cap", "25", "--proxmox-slots", "0", "--hyperv-slots", "2"},
		{"route-check", "--provider", "azure", "--monthly-spend", "190", "--monthly-cap", "180", "--proxmox-slots", "0", "--hyperv-slots", "0"},
	}
	for i, args := range routeCases {
		buf.Reset()
		if err := nightlyCommand(ctx, args, &buf); err != nil {
			t.Fatalf("route-check case %d error = %v", i, err)
		}
		var dec map[string]any
		if err := json.Unmarshal(buf.Bytes(), &dec); err != nil {
			t.Fatalf("route-check case %d invalid JSON: %v", i, err)
		}
	}
}

func TestBoardFreeLimitedBufferAndResolveNeutralProducerW30(t *testing.T) {
	// limitedBuffer ceiling checks.
	var raw bytes.Buffer
	lb := &limitedBuffer{buf: &raw, max: 8}
	if n, err := lb.Write([]byte("1234")); err != nil || n != 4 {
		t.Fatalf("limitedBuffer.Write(4) = %d, %v", n, err)
	}
	if n, err := lb.Write([]byte("5678")); err != nil || n != 4 {
		t.Fatalf("limitedBuffer.Write(4) = %d, %v", n, err)
	}
	if _, err := lb.Write([]byte("9")); err == nil {
		t.Fatal("limitedBuffer.Write over ceiling expected error")
	}

	// custodianHelperProducer guardrails.
	if _, err := (custodianHelperProducer{}).ProduceNeutralReceipt(context.Background(), store.NeutralChallenge{}); !errors.Is(err, boardclient.ErrNeutralUnavailable) {
		t.Fatalf("empty helperPath err = %v, want ErrNeutralUnavailable", err)
	}
	if _, err := (custodianHelperProducer{helperPath: "/nonexistent"}).ProduceNeutralReceipt(nil, store.NeutralChallenge{}); !errors.Is(err, boardclient.ErrNeutralUnavailable) {
		t.Fatalf("nil ctx err = %v, want ErrNeutralUnavailable", err)
	}

	// boardFreeCommand usage checks.
	if err := boardFreeCommand(context.Background(), nil); err == nil {
		t.Fatal("boardFreeCommand(nil) expected usage error")
	}
	if err := boardFreeCommand(context.Background(), []string{"../invalid"}); err == nil {
		t.Fatal("boardFreeCommand(invalid board) expected usage error")
	}

	// resolveNeutralProducer partial env, bad key ID, bad key file, bad profile.
	partial := map[string]string{envNeutralKeyID: "custodian-1"}
	if _, err := resolveNeutralProducer(func(k string) string { return partial[k] }); err == nil {
		t.Fatal("resolveNeutralProducer(partial env) expected error")
	}

	dir := t.TempDir()
	profilePath := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(profilePath, []byte(`{"not":"valid-profile"}`), 0o600); err != nil {
		t.Fatalf("WriteFile(profile): %v", err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	keyPath := filepath.Join(dir, "neutral.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(neutral.key): %v", err)
	}
	badIDEnv := map[string]string{
		envNeutralProfileFile: profilePath,
		envNeutralKeyID:       "bad key/id!",
		envNeutralKeyFile:     keyPath,
	}
	if _, err := resolveNeutralProducer(func(k string) string { return badIDEnv[k] }); err == nil {
		t.Fatal("resolveNeutralProducer(bad key ID / bad profile) expected error")
	}
	// readNeutralSigningSeed valid vs malformed.
	gotSeed, err := readNeutralSigningSeed(keyPath)
	if err != nil || len(gotSeed) != ed25519.SeedSize {
		t.Fatalf("readNeutralSigningSeed(valid) = len %d, err %v", len(gotSeed), err)
	}
	badKeyPath := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(badKeyPath, []byte("not-base64!!!"), 0o600); err != nil {
		t.Fatalf("WriteFile(bad.key): %v", err)
	}
	if _, err := readNeutralSigningSeed(badKeyPath); err == nil {
		t.Fatal("readNeutralSigningSeed(bad) expected error")
	}
	if _, err := readNeutralSigningSeed(filepath.Join(dir, "missing.key")); err == nil {
		t.Fatal("readNeutralSigningSeed(missing) expected error")
	}
}

func TestServeConfigValidationAndCheckoutRootW30(t *testing.T) {
	// Clear required serve env vars via t.Setenv + os.Unsetenv so cleanup restores prior state.
	serveVars := []string{
		"RA8_CI_DATABASE_URL",
		"RA8_CI_TLS_CERT",
		"RA8_CI_TLS_KEY",
		"RA8_CI_CLIENT_CA",
		"RA8_CI_LISTEN_ADDR",
		"RA8_CI_TERRAFORM_STATE_KEY_FILE",
		"RA8_CI_DEPLOYMENT_FILE",
		"RA8_CI_BOARD_AGENT_KEYS_FILE",
		"RA8_CI_HIL_ARTIFACT_DIR",
	}
	for _, k := range serveVars {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	// 1. Missing required serve env vars -> descriptive error.
	if err := serve(context.Background()); err == nil || !strings.Contains(err.Error(), "RA8_CI_DATABASE_URL") {
		t.Fatalf("serve(missing env) = %v", err)
	}

	// 2. Required vars present, bad deployment file -> load deployment error.
	dir := t.TempDir()
	t.Setenv("RA8_CI_DATABASE_URL", "postgres://user:pass@localhost:5432/ra8ci?sslmode=disable")
	t.Setenv("RA8_CI_TLS_CERT", filepath.Join(dir, "missing-cert.pem"))
	t.Setenv("RA8_CI_TLS_KEY", filepath.Join(dir, "missing-key.pem"))
	t.Setenv("RA8_CI_CLIENT_CA", filepath.Join(dir, "missing-ca.pem"))
	t.Setenv("RA8_CI_LISTEN_ADDR", "127.0.0.1:0")
	t.Setenv("RA8_CI_TERRAFORM_STATE_KEY_FILE", filepath.Join(dir, "state.key"))
	t.Setenv("RA8_CI_DEPLOYMENT_FILE", filepath.Join(dir, "missing-deployment.json"))
	if err := serve(context.Background()); err == nil || !strings.Contains(err.Error(), "load deployment configuration") {
		t.Fatalf("serve(missing deployment) = %v", err)
	}

	// 3. Valid deployment JSON, missing board-agent keys file -> board-agent trust error.
	depFile := filepath.Join(dir, "deployment.json")
	if err := os.WriteFile(depFile, []byte(`{"version":1,"board_repositories":{"ek-ra8d2":"bsikar/ra8-firmware"}}`), 0o600); err != nil {
		t.Fatalf("WriteFile(deployment.json): %v", err)
	}
	t.Setenv("RA8_CI_DEPLOYMENT_FILE", depFile)
	t.Setenv("RA8_CI_BOARD_AGENT_KEYS_FILE", filepath.Join(dir, "missing-keys.json"))
	if err := serve(context.Background()); err == nil || !strings.Contains(err.Error(), "board-agent trust allowlist") {
		t.Fatalf("serve(missing board keys) = %v", err)
	}

	// 4. Valid deployment JSON + valid empty board-agent keys, missing TLS cert -> load TLS identity error.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	keysFile := filepath.Join(dir, "board_keys.json")
	keysPayload := `{"schema_version":1,"agents":[{"key_id":"custodian-w30","public_key_base64":"` + base64.StdEncoding.EncodeToString(pub) + `"}]}`
	if err := os.WriteFile(keysFile, []byte(keysPayload), 0o600); err != nil {
		t.Fatalf("WriteFile(board_keys.json): %v", err)
	}
	t.Setenv("RA8_CI_BOARD_AGENT_KEYS_FILE", keysFile)
	if err := serve(context.Background()); err == nil || !strings.Contains(err.Error(), "load TLS identity") {
		t.Fatalf("serve(missing TLS identity) = %v", err)
	}

	// resolveCheckoutRoot & findFirmwareRoot & findCheckoutRoot coverage.
	if _, err := resolveCheckoutRoot("TEST_ROOT", ""); err == nil {
		t.Fatal("resolveCheckoutRoot(empty) expected error")
	}
	if _, err := resolveCheckoutRoot("TEST_ROOT", " /tmp "); err == nil {
		t.Fatal("resolveCheckoutRoot(whitespace) expected error")
	}
	if _, err := resolveCheckoutRoot("TEST_ROOT", "relative/path"); err == nil {
		t.Fatal("resolveCheckoutRoot(relative) expected error")
	}
	if _, err := resolveCheckoutRoot("TEST_ROOT", filepath.Join(dir, "nonexistent")); err == nil {
		t.Fatal("resolveCheckoutRoot(nonexistent) expected error")
	}
	nonGit := t.TempDir()
	if _, err := resolveCheckoutRoot("TEST_ROOT", nonGit); err == nil {
		t.Fatal("resolveCheckoutRoot(non-git) expected error")
	}
	gitDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(gitDir, ".git"), 0o700); err != nil {
		t.Fatalf("Mkdir(.git): %v", err)
	}
	gotRoot, err := resolveCheckoutRoot("TEST_ROOT", gitDir)
	if err != nil || gotRoot == "" {
		t.Fatalf("resolveCheckoutRoot(valid) = %q, %v", gotRoot, err)
	}

	t.Setenv("RA8_CI_CHECKOUT", "")
	_ = os.Unsetenv("RA8_CI_CHECKOUT")
	t.Setenv("RA8_CI_FIRMWARE_ROOT", "")
	_ = os.Unsetenv("RA8_CI_FIRMWARE_ROOT")
	if _, err := findFirmwareRoot(); err == nil {
		t.Fatal("findFirmwareRoot(unset) expected error")
	}
	t.Setenv("RA8_CI_FIRMWARE_ROOT", gitDir)
	if _, err := findFirmwareRoot(); err == nil || !strings.Contains(err.Error(), "examples") {
		t.Fatalf("findFirmwareRoot(no examples) = %v", err)
	}
	if err := os.Mkdir(filepath.Join(gitDir, "examples"), 0o700); err != nil {
		t.Fatalf("Mkdir(examples): %v", err)
	}
	if fwRoot, err := findFirmwareRoot(); err != nil || fwRoot == "" {
		t.Fatalf("findFirmwareRoot(valid) = %q, %v", fwRoot, err)
	}
	t.Setenv("RA8_CI_CHECKOUT", gitDir)
	if coRoot, err := findCheckoutRoot(); err != nil || coRoot == "" {
		t.Fatalf("findCheckoutRoot(valid) = %q, %v", coRoot, err)
	}
}

func TestCLINightlyAndCheckoutConcurrentRaceW30(t *testing.T) {
	gitDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(gitDir, ".git"), 0o700); err != nil {
		t.Fatalf("Mkdir(.git): %v", err)
	}
	ctx := context.Background()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				var out bytes.Buffer
				if err := nightlyRouteCheckCommand(ctx, []string{
					"--provider", "azure",
					"--daily-spend", "21",
					"--daily-cap", "25",
					"--proxmox-slots", "2",
				}, &out); err != nil {
					t.Errorf("worker %d iter %d route-check: %v", worker, i, err)
					return
				}
				out.Reset()
				if err := nightlySoakCommand(ctx, []string{"--boards", "ek-ra8d2", "--dry-run", "--json"}, &out); err != nil {
					t.Errorf("worker %d iter %d soak: %v", worker, i, err)
					return
				}
				if _, err := resolveCheckoutRoot("RACE_ROOT", gitDir); err != nil {
					t.Errorf("worker %d iter %d resolveCheckoutRoot: %v", worker, i, err)
					return
				}
				var raw bytes.Buffer
				lb := &limitedBuffer{buf: &raw, max: 16}
				if _, err := lb.Write([]byte("hello")); err != nil {
					t.Errorf("worker %d iter %d limitedBuffer: %v", worker, i, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzCLINightlyRouteAndCheckoutRootW30(f *testing.F) {
	f.Add("azure", 10.0, 25.0, 80.0, 2, 1, "relative/path")
	f.Add("gcp", 30.0, 25.0, 50.0, 0, 2, "  /padded  ")
	f.Add("", -5.0, 0.0, 120.0, -1, -1, "")

	f.Fuzz(func(t *testing.T, provider string, spend, capUSD, threshold float64, proxmox, hyperv int, candidate string) {
		var out bytes.Buffer
		_ = nightlyRouteCheckCommand(context.Background(), []string{
			"--provider", provider,
			"--daily-spend", formatFloatArgW30(spend),
			"--daily-cap", formatFloatArgW30(capUSD),
			"--threshold", formatFloatArgW30(threshold),
			"--proxmox-slots", formatIntArgW30(proxmox),
			"--hyperv-slots", formatIntArgW30(hyperv),
		}, &out)
		_, _ = resolveCheckoutRoot("FUZZ_ROOT", candidate)
	})
}

func formatFloatArgW30(v float64) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "0"
	}
	return string(b)
}

func formatIntArgW30(v int) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "0"
	}
	return string(b)
}
