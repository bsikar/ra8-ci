// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
)

const (
	sampleFWRPCHash     = "fw_rpc-0.1.0-FrPYnWJGAwCxcIV_jWIIMR6riwqD4pinU8uxdxjekNox"
	sampleFWRPCV2Hash   = "fw_rpc-0.2.0-GrPYnWJGAwCxcIV_jWIIMR6riwqD4pinU8uxdxjekNoy"
	sampleTargetHash    = "ra8_target_model-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN"
	sampleTargetV2Hash  = "ra8_target_model-0.2.0-Qd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElP"
	sampleZigMCPHash    = "zig_mcp-0.1.0-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFGH"
	sampleZigMCPV2Hash  = "zig_mcp-0.2.0-ZbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEFGZ"
	sampleEmuSHA        = "0123456789abcdef0123456789abcdef01234567"
	sampleEmuNewSHA     = "fedcba9876543210fedcba9876543210fedcba98"
	sampleEmuHash       = "ra8_emulator-0.0.0-EmUlAtOrHaSh0123456789abcdef0123456789ABCDEF"
	sampleEmuNewHash    = "ra8_emulator-0.0.0-NeWeMuLaToRhAsH0123456789abcdef0123456789AB"
	sampleFWRPCURL      = "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz"
	sampleFWRPCV2URL    = "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.2.0.tar.gz"
	sampleTargetURL     = "https://github.com/bsikar/ra8-target-model/archive/refs/tags/v0.1.0.tar.gz"
	sampleTargetV2URL   = "https://github.com/bsikar/ra8-target-model/archive/refs/tags/v0.2.0.tar.gz"
	sampleZigMCPURL     = "https://github.com/bsikar/zig-mcp/archive/refs/tags/v0.1.0.tar.gz"
	sampleZigMCPV2URL   = "https://github.com/bsikar/zig-mcp/archive/refs/tags/v0.2.0.tar.gz"
	sampleEmuArchiveURL = "https://github.com/bsikar/ra8-emulator/archive/" + sampleEmuSHA + ".tar.gz"
)

func sampleFirmwareZon(fwRPCURL, fwRPCHash, tmURL, tmHash, extraDeps string) string {
	return `// SPDX-License-Identifier: MIT
.{
    .name = .ra8_firmware,
    .version = "0.1.0",
    .fingerprint = 0x44ffd43a8d30a81d,
    .minimum_zig_version = "0.17.0",
    .dependencies = .{
        .fw_rpc = .{
            .url = "` + fwRPCURL + `",
            .hash = "` + fwRPCHash + `",
        },
        .ra8_target_model = .{
            .url = "` + tmURL + `",
            .hash = "` + tmHash + `",
        },` + extraDeps + `
    },
    .paths = .{ "build.zig", "build.zig.zon", "libs" },
}
`
}

func sampleEmulatorZon(fwRPCURL, fwRPCHash, tmURL, tmHash, mcpBlock string) string {
	return `.{
    .name = .ra8_emulator,
    .version = "0.0.0",
    .fingerprint = 0xd7a6ec1532845ea,
    .minimum_zig_version = "0.17.0",
    .dependencies = .{
        .fw_rpc = .{
            .url = "` + fwRPCURL + `",
            .hash = "` + fwRPCHash + `",
        },
        .ra8_target_model = .{
            .url = "` + tmURL + `",
            .hash = "` + tmHash + `",
        },` + mcpBlock + `
    },
    .paths = .{ "build.zig", "build.zig.zon", "src" },
}
`
}

func sampleHarnessZon(emuURL, emuHash, extraDeps string) string {
	return `.{
    .name = .eil_harness,
    .version = "0.1.0",
    .minimum_zig_version = "0.17.0",
    .dependencies = .{
        .ra8_emulator = .{
            .url = "` + emuURL + `",
            .hash = "` + emuHash + `",
        },` + extraDeps + `
    },
    .paths = .{ "build.zig", "build.zig.zon", "src" },
}
`
}

func TestParseZonAndEnsureLazy(t *testing.T) {
	t.Parallel()

	emuSrc := sampleEmulatorZon(sampleFWRPCURL, sampleFWRPCHash, sampleTargetURL, sampleTargetHash, `
        .zig_mcp = .{
            .url = "`+sampleZigMCPURL+`",
            .hash = "`+sampleZigMCPHash+`",
        },`)

	m, err := ParseZon(emuSrc)
	if err != nil {
		t.Fatalf("ParseZon failed: %v", err)
	}
	if m.Name != "ra8_emulator" || !m.HasFingerprint || m.Fingerprint != EmulatorFingerprint {
		t.Fatalf("unexpected manifest header: %+v", m)
	}
	if got := m.Dependencies[FWRPCDepName].Hash; got != sampleFWRPCHash {
		t.Fatalf("fw_rpc hash = %q, want %q", got, sampleFWRPCHash)
	}
	if m.Dependencies[ZigMCPDepName].Lazy {
		t.Fatal("expected zig_mcp lazy=false before EnsureDependencyLazy")
	}

	updated, err := EnsureDependencyLazy(emuSrc, ZigMCPDepName)
	if err != nil {
		t.Fatalf("EnsureDependencyLazy failed: %v", err)
	}
	m2, err := ParseZon(updated)
	if err != nil {
		t.Fatalf("ParseZon after EnsureDependencyLazy failed: %v", err)
	}
	if !m2.Dependencies[ZigMCPDepName].Lazy {
		t.Fatal("expected zig_mcp lazy=true after EnsureDependencyLazy")
	}

	// Idempotent when already lazy.
	updatedAgain, err := EnsureDependencyLazy(updated, ZigMCPDepName)
	if err != nil || updatedAgain != updated {
		t.Fatalf("EnsureDependencyLazy not idempotent: err=%v", err)
	}
}

func TestCheckDiamondPinsCleanAndSyntheticSkews(t *testing.T) {
	t.Parallel()

	cleanFW, _ := ParseZon(sampleFirmwareZon(sampleFWRPCURL, sampleFWRPCHash, sampleTargetURL, sampleTargetHash, ""))
	cleanEmu, _ := ParseZon(sampleEmulatorZon(sampleFWRPCURL, sampleFWRPCHash, sampleTargetURL, sampleTargetHash, `
        .zig_mcp = .{
            .url = "`+sampleZigMCPURL+`",
            .hash = "`+sampleZigMCPHash+`",
            .lazy = true,
        },`))
	cleanHarness, _ := ParseZon(sampleHarnessZon(sampleEmuArchiveURL, sampleEmuHash, ""))
	cleanLeafRPC, _ := ParseZon(`.{ .name = .fw_rpc, .version = "0.1.0", .fingerprint = 0x1b029be59dd8b316, .dependencies = .{} }`)
	cleanLeafTM, _ := ParseZon(`.{ .name = .ra8_target_model, .version = "0.1.0", .fingerprint = 0xe926d4588da5df3d, .dependencies = .{} }`)
	cleanLeafMCP, _ := ParseZon(`.{ .name = .zig_mcp, .version = "0.1.0", .fingerprint = 0x1c29ab0b7cd289da, .dependencies = .{} }`)

	rep := CheckDiamondPins(DiamondInput{
		Firmware: cleanFW,
		Emulator: cleanEmu,
		Harness:  &cleanHarness,
		Leaves:   []ZonManifest{cleanLeafRPC, cleanLeafTM, cleanLeafMCP},
	})
	if !rep.OK || len(rep.Violations) != 0 {
		t.Fatalf("expected clean 3-level DAG to pass, got %+v", rep)
	}

	// Synthetic skew 1: fw_rpc hash mismatch.
	skewEmu, _ := ParseZon(sampleEmulatorZon(sampleFWRPCV2URL, sampleFWRPCV2Hash, sampleTargetURL, sampleTargetHash, ""))
	skewRep := CheckDiamondPins(DiamondInput{Firmware: cleanFW, Emulator: skewEmu, Harness: &cleanHarness})
	if skewRep.OK {
		t.Fatal("expected synthetic fw_rpc diamond skew to FAIL")
	}
	assertHasViolation(t, skewRep, "diamond_hash_skew", FWRPCDepName)
	assertHasViolation(t, skewRep, "diamond_url_skew", FWRPCDepName)

	// Synthetic skew 2: ra8_emulator leaked into root firmware ZON.
	badRootFW, _ := ParseZon(sampleFirmwareZon(sampleFWRPCURL, sampleFWRPCHash, sampleTargetURL, sampleTargetHash, `
        .ra8_emulator = .{ .url = "`+sampleEmuArchiveURL+`", .hash = "`+sampleEmuHash+`" },`))
	rootLeakRep := CheckDiamondPins(DiamondInput{Firmware: badRootFW, Emulator: cleanEmu})
	if rootLeakRep.OK {
		t.Fatal("expected root ra8_emulator pin to FAIL")
	}
	assertHasViolation(t, rootLeakRep, "root_emulator_pin", EmulatorDepName)

	// Synthetic skew 3: zig_mcp leaked into firmware or non-lazy in emulator.
	nonLazyEmu, _ := ParseZon(sampleEmulatorZon(sampleFWRPCURL, sampleFWRPCHash, sampleTargetURL, sampleTargetHash, `
        .zig_mcp = .{ .url = "`+sampleZigMCPURL+`", .hash = "`+sampleZigMCPHash+`" },`))
	nonLazyRep := CheckDiamondPins(DiamondInput{Firmware: cleanFW, Emulator: nonLazyEmu})
	if nonLazyRep.OK {
		t.Fatal("expected non-lazy zig_mcp in emulator to FAIL")
	}
	assertHasViolation(t, nonLazyRep, "emulator_zig_mcp_not_lazy", ZigMCPDepName)

	badLeafDep, _ := ParseZon(`.{ .name = .fw_rpc, .version = "0.1.0", .fingerprint = 0x1b029be59dd8b316, .dependencies = .{ .oops = .{ .path = "../x" } } }`)
	badLeafFP, _ := ParseZon(`.{ .name = .zig_mcp, .version = "0.1.0", .fingerprint = 0xdeadbeef, .dependencies = .{} }`)
	leafRep := CheckDiamondPins(DiamondInput{Firmware: cleanFW, Emulator: cleanEmu, Leaves: []ZonManifest{badLeafDep, badLeafFP}})
	if leafRep.OK {
		t.Fatal("expected non-empty leaf deps and wrong fingerprint to FAIL")
	}
	assertHasViolation(t, leafRep, "leaf_non_empty_deps", FWRPCDepName)
	assertHasViolation(t, leafRep, "leaf_fingerprint_mismatch", ZigMCPDepName)
}

func assertHasViolation(t *testing.T, rep DiamondReport, code, dep string) {
	t.Helper()
	for _, v := range rep.Violations {
		if v.Code == code && (dep == "" || v.Dependency == dep) {
			return
		}
	}
	t.Fatalf("expected violation code=%q dep=%q in %+v", code, dep, rep.Violations)
}

type fakeRunner struct {
	calls  [][]string
	onCall func(dir, name string, args []string) (string, error)
}

func (f *fakeRunner) Run(_ context.Context, dir, name string, args ...string) (string, error) {
	call := append([]string{dir, name}, args...)
	f.calls = append(f.calls, call)
	if f.onCall != nil {
		return f.onCall(dir, name, args)
	}
	return "", nil
}

type fakeGitHub struct {
	files      map[string]string
	prReqs     []RollingPRRequest
	dispatches []struct {
		repo, wf, ref string
		inputs        map[string]string
	}
}

func (g *fakeGitHub) FetchFileAtRef(_ context.Context, repo, filePath, ref string) (string, error) {
	key := repo + "@" + ref + ":" + filePath
	v, ok := g.files[key]
	if !ok {
		return "", errors.New("not found: " + key)
	}
	return v, nil
}

func (g *fakeGitHub) UpsertRollingPR(_ context.Context, req RollingPRRequest) (RollingPRResult, error) {
	g.prReqs = append(g.prReqs, req)
	return RollingPRResult{Number: 42, URL: "https://github.com/" + req.Repo + "/pull/42", Created: true}, nil
}

func (g *fakeGitHub) DispatchWorkflow(_ context.Context, repo, wf, ref string, inputs map[string]string) error {
	g.dispatches = append(g.dispatches, struct {
		repo, wf, ref string
		inputs        map[string]string
	}{repo: repo, wf: wf, ref: ref, inputs: inputs})
	return nil
}

func TestWave1DryRunAndZigMCPLazyTermination(t *testing.T) {
	t.Parallel()

	// Dry-run fw-rpc propagates to firmware in Wave 2.
	dryRes, err := RunWave1(context.Background(), Wave1Request{
		LeafRepo: "bsikar/fw-rpc",
		Tag:      "v0.2.0",
		DryRun:   true,
	})
	if err != nil {
		t.Fatalf("Wave1 dry-run failed: %v", err)
	}
	if !dryRes.PropagatesToFirmware || dryRes.EnforceLazy || dryRes.PRTitle != "chore(deps): bump fw_rpc to v0.2.0" {
		t.Fatalf("unexpected Wave1 fw-rpc result: %+v", dryRes)
	}

	// Live mock zig-mcp preserves .lazy = true and terminates at Wave 1.
	emuDir := t.TempDir()
	runner := &fakeRunner{
		onCall: func(dir, name string, args []string) (string, error) {
			if name == "zig" && len(args) == 3 && args[0] == "fetch" && args[1] == "--save=zig_mcp" {
				// Simulate `zig fetch --save=zig_mcp` stripping .lazy = true.
				updated := sampleEmulatorZon(sampleFWRPCURL, sampleFWRPCHash, sampleTargetURL, sampleTargetHash, `
        .zig_mcp = .{
            .url = "`+sampleZigMCPV2URL+`",
            .hash = "`+sampleZigMCPV2Hash+`",
        },`)
				return "", os.WriteFile(filepath.Join(dir, "build.zig.zon"), []byte(updated), 0o644)
			}
			return "", nil
		},
	}
	gh := &fakeGitHub{}
	res, err := RunWave1(context.Background(), Wave1Request{
		LeafRepo:    "bsikar/zig-mcp",
		Tag:         "v0.2.0",
		EmulatorDir: emuDir,
		Runner:      runner,
		GitHub:      gh,
	})
	if err != nil {
		t.Fatalf("Wave1 zig-mcp failed: %v", err)
	}
	if res.PropagatesToFirmware {
		t.Fatal("zig-mcp must NOT propagate to ra8-firmware")
	}
	if !res.EnforceLazy || res.UpdatedHash != sampleZigMCPV2Hash {
		t.Fatalf("unexpected zig-mcp Wave1 result: %+v", res)
	}
	if len(gh.prReqs) != 1 || gh.prReqs[0].Repo != EmulatorRepo || gh.prReqs[0].Base != "dev" {
		t.Fatalf("unexpected PR requests: %+v", gh.prReqs)
	}
	parsed, err := ParseZonFile(filepath.Join(emuDir, "build.zig.zon"))
	if err != nil || !parsed.Dependencies[ZigMCPDepName].Lazy {
		t.Fatalf("expected .lazy = true preserved on disk, parsed=%+v err=%v", parsed, err)
	}

	// Reject bad tag (command injection / non-semver).
	if _, err := RunWave1(context.Background(), Wave1Request{LeafRepo: "bsikar/fw-rpc", Tag: "v1.0.0;rm -rf /", DryRun: true}); err == nil {
		t.Fatal("expected invalid tag to be rejected")
	}
}

func TestWave2AtomicLockstepAndSkewRefusal(t *testing.T) {
	t.Parallel()

	fwDir := t.TempDir()
	harnessDir := filepath.Join(fwDir, "tools", "eil_harness")
	if err := os.MkdirAll(harnessDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fwDir, "build.zig.zon"),
		[]byte(sampleFirmwareZon(sampleFWRPCURL, sampleFWRPCHash, sampleTargetURL, sampleTargetHash, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(harnessDir, "build.zig.zon"),
		[]byte(sampleHarnessZon(sampleEmuArchiveURL, sampleEmuHash, "")), 0o644); err != nil {
		t.Fatal(err)
	}

	// Emulator at sampleEmuNewSHA bumped fw_rpc to v0.2.0 AND zig_mcp to v0.2.0.
	emuZonAtNewSHA := sampleEmulatorZon(sampleFWRPCV2URL, sampleFWRPCV2Hash, sampleTargetURL, sampleTargetHash, `
        .zig_mcp = .{
            .url = "`+sampleZigMCPV2URL+`",
            .hash = "`+sampleZigMCPV2Hash+`",
            .lazy = true,
        },`)
	gh := &fakeGitHub{
		files: map[string]string{
			EmulatorRepo + "@" + sampleEmuNewSHA + ":build.zig.zon": emuZonAtNewSHA,
		},
	}

	// 1. Dry-run plans BOTH harness ra8_emulator AND root fw_rpc (NOT zig_mcp!) and passes diamond check.
	dryRes, err := RunWave2(context.Background(), Wave2Request{
		EmulatorSHA: sampleEmuNewSHA,
		FirmwareDir: fwDir,
		DryRun:      true,
		GitHub:      gh,
	})
	if err != nil {
		t.Fatalf("Wave2 dry-run failed: %v", err)
	}
	if !dryRes.RootZonTouched || !dryRes.DiamondPostPass || len(dryRes.AtomicUpdates) != 2 {
		t.Fatalf("unexpected Wave2 dry-run result: %+v", dryRes)
	}
	for _, u := range dryRes.AtomicUpdates {
		if u.DepName == ZigMCPDepName {
			t.Fatal("Wave2 must never touch zig_mcp in ra8-firmware")
		}
	}

	// 2. Live mock execution: updates both ZON files in 1 single git commit & upserts PR.
	emuNewURL := "https://github.com/bsikar/ra8-emulator/archive/" + sampleEmuNewSHA + ".tar.gz"
	runner := &fakeRunner{
		onCall: func(dir, name string, args []string) (string, error) {
			if name == "zig" && len(args) == 3 && args[0] == "fetch" {
				switch args[1] {
				case "--save=ra8_emulator":
					return "", os.WriteFile(filepath.Join(dir, "build.zig.zon"),
						[]byte(sampleHarnessZon(emuNewURL, sampleEmuNewHash, "")), 0o644)
				case "--save=fw_rpc":
					return "", os.WriteFile(filepath.Join(dir, "build.zig.zon"),
						[]byte(sampleFirmwareZon(sampleFWRPCV2URL, sampleFWRPCV2Hash, sampleTargetURL, sampleTargetHash, "")), 0o644)
				}
			}
			return "", nil
		},
	}
	liveRes, err := RunWave2(context.Background(), Wave2Request{
		EmulatorSHA: sampleEmuNewSHA,
		FirmwareDir: fwDir,
		Runner:      runner,
		GitHub:      gh,
	})
	if err != nil {
		t.Fatalf("Wave2 live mock failed: %v", err)
	}
	if !liveRes.DiamondPostPass || liveRes.PR == nil || liveRes.PR.Number != 42 {
		t.Fatalf("unexpected Wave2 live result: %+v", liveRes)
	}
	gitCommits := 0
	for _, call := range runner.calls {
		if call[1] == "git" && len(call) > 2 && call[2] == "commit" {
			gitCommits++
		}
	}
	if gitCommits != 1 {
		t.Fatalf("expected exactly 1 atomic commit, got %d", gitCommits)
	}

	// 3. Synthetic post-fetch diamond skew MUST refuse to commit or open PR.
	skewDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(skewDir, "tools", "eil_harness"), 0o755)
	_ = os.WriteFile(filepath.Join(skewDir, "build.zig.zon"),
		[]byte(sampleFirmwareZon(sampleFWRPCURL, sampleFWRPCHash, sampleTargetURL, sampleTargetHash, "")), 0o644)
	_ = os.WriteFile(filepath.Join(skewDir, "tools", "eil_harness", "build.zig.zon"),
		[]byte(sampleHarnessZon(sampleEmuArchiveURL, sampleEmuHash, "")), 0o644)
	badRunner := &fakeRunner{
		onCall: func(dir, name string, args []string) (string, error) {
			if name == "zig" && len(args) == 3 && args[1] == "--save=fw_rpc" {
				// Simulate corrupt/skewed hash written on disk.
				return "", os.WriteFile(filepath.Join(dir, "build.zig.zon"),
					[]byte(sampleFirmwareZon(sampleFWRPCV2URL, "fw_rpc-0.2.0-WRONGSKEWHASH1234567890123456789012345", sampleTargetURL, sampleTargetHash, "")), 0o644)
			}
			return "", nil
		},
	}
	ghSkew := &fakeGitHub{files: gh.files}
	if _, err := RunWave2(context.Background(), Wave2Request{
		EmulatorSHA: sampleEmuNewSHA,
		FirmwareDir: skewDir,
		Runner:      badRunner,
		GitHub:      ghSkew,
	}); err == nil {
		t.Fatal("expected Wave2 to fail and refuse commit on post-fetch diamond skew")
	}
	if len(ghSkew.prReqs) != 0 {
		t.Fatalf("expected 0 PRs opened on skew refusal, got %d", len(ghSkew.prReqs))
	}
}

func TestAppTokenSourceAndHTTPClientGitHub(t *testing.T) {
	t.Parallel()

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privKey),
	})

	var tokenCalls atomic.Int32
	var createdPR atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app/installations/99/access_tokens":
			auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			tok, err := jwt.Parse(auth, func(*jwt.Token) (any, error) { return &privKey.PublicKey, nil })
			if err != nil || !tok.Valid {
				http.Error(w, "bad jwt", http.StatusUnauthorized)
				return
			}
			tokenCalls.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "ghs_test_app_token_123",
				"expires_at": time.Now().Add(30 * time.Minute).UTC(),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/bsikar/ra8-emulator/contents/build.zig.zon":
			if r.Header.Get("Authorization") != "Bearer ghs_test_app_token_123" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			content := sampleEmulatorZon(sampleFWRPCURL, sampleFWRPCHash, sampleTargetURL, sampleTargetHash, "")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString([]byte(content)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/bsikar/ra8-emulator/pulls":
			if !createdPR.Load() {
				_, _ = w.Write([]byte("[]"))
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"number": 77, "html_url": "https://github.com/bsikar/ra8-emulator/pull/77"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/bsikar/ra8-emulator/pulls":
			createdPR.Store(true)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   77,
				"html_url": "https://github.com/bsikar/ra8-emulator/pull/77",
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/bsikar/ra8-emulator/pulls/77":
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   77,
				"html_url": "https://github.com/bsikar/ra8-emulator/pull/77",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/bsikar/ra8-firmware/actions/workflows/target-model-parity.yml/dispatches":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "unexpected route: "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	src, err := NewAppTokenSource(AppConfig{
		APIBaseURL:     srv.URL,
		AppID:          "12345",
		InstallationID: 99,
		PrivateKeyPEM:  pemBytes,
		HTTPClient:     srv.Client(),
		AllowCustomURL: true,
	})
	if err != nil {
		t.Fatalf("NewAppTokenSource failed: %v", err)
	}
	client, err := NewHTTPClientGitHub(srv.URL, true, src, "", srv.Client())
	if err != nil {
		t.Fatalf("NewHTTPClientGitHub failed: %v", err)
	}

	// Fetch file + test token cache.
	gotZon, err := client.FetchFileAtRef(context.Background(), EmulatorRepo, "build.zig.zon", sampleEmuSHA)
	if err != nil || !strings.Contains(gotZon, sampleFWRPCHash) {
		t.Fatalf("FetchFileAtRef failed: err=%v", err)
	}
	if _, err := client.FetchFileAtRef(context.Background(), EmulatorRepo, "build.zig.zon", sampleEmuSHA); err != nil {
		t.Fatalf("second FetchFileAtRef failed: %v", err)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected cached token (1 mint call), got %d", tokenCalls.Load())
	}

	// Upsert rolling PR: first creates, second updates.
	pr1, err := client.UpsertRollingPR(context.Background(), RollingPRRequest{
		Repo: EmulatorRepo, Head: "pin-bot/wave1-fw_rpc", Base: "dev", Title: "chore(deps): bump fw_rpc to v0.2.0", Body: "body",
	})
	if err != nil || !pr1.Created || pr1.Number != 77 {
		t.Fatalf("expected PR create #77, got %+v err=%v", pr1, err)
	}
	pr2, err := client.UpsertRollingPR(context.Background(), RollingPRRequest{
		Repo: EmulatorRepo, Head: "pin-bot/wave1-fw_rpc", Base: "dev", Title: "chore(deps): bump fw_rpc to v0.2.1", Body: "body2",
	})
	if err != nil || pr2.Created || pr2.Number != 77 {
		t.Fatalf("expected PR update #77, got %+v err=%v", pr2, err)
	}

	// Silicon parity dispatch.
	parityRes, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA:     sampleEmuSHA,
		TargetModelZigHash: sampleTargetV2Hash,
		PRNumber:           12,
		GitHub:             client,
	})
	if err != nil || !parityRes.Dispatched || parityRes.Inputs["pr_number"] != "12" {
		t.Fatalf("DispatchSiliconParity failed: res=%+v err=%v", parityRes, err)
	}

	// Reject mismatched prefix on target_model_zig_hash.
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA:     sampleEmuSHA,
		TargetModelZigHash: sampleFWRPCHash,
		DryRun:             true,
	}); err == nil {
		t.Fatal("expected fw_rpc hash to be rejected for ra8_target_model parity dispatch")
	}
}
