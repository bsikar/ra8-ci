// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func w36GenRSAKeyPEM(t *testing.T, pkcs8 bool) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	if pkcs8 {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatalf("marshal pkcs8: %v", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func TestPinbotW36DagAndExtractRefFromArchiveURL(t *testing.T) {
	if _, ok := LookupLeafByRepo("bsikar/unknown"); ok {
		t.Fatal("expected miss for unknown leaf repo")
	}
	if _, ok := LookupLeafByDep("unknown_dep"); ok {
		t.Fatal("expected miss for unknown leaf dep")
	}
	if err := ValidateCommitSHA(strings.Repeat("A", 40)); err == nil {
		t.Fatal("expected uppercase commit SHA rejection")
	}
	if err := ValidateZigHash("not-a-valid-zig-hash"); err == nil {
		t.Fatal("expected invalid zig hash rejection")
	}
	if _, err := ArchiveTagURL("other/repo", "v1.0.0"); err == nil {
		t.Fatal("expected invalid owner rejection")
	}
	if _, err := ArchiveTagURL("bsikar/bad repo", "v1.0.0"); err == nil {
		t.Fatal("expected invalid repo char rejection")
	}
	if _, err := ArchiveTagURL("bsikar/fw-rpc", "1.0.0"); err == nil {
		t.Fatal("expected invalid semver rejection")
	}
	if _, err := ArchiveCommitURL("other/repo", strings.Repeat("a", 40)); err == nil {
		t.Fatal("expected invalid repo rejection in ArchiveCommitURL")
	}
	if _, err := ArchiveCommitURL("bsikar/ra8-emulator", "short"); err == nil {
		t.Fatal("expected invalid sha rejection in ArchiveCommitURL")
	}

	tagURL, err := ArchiveTagURL("bsikar/fw-rpc", "v0.2.1-rc.1")
	if err != nil {
		t.Fatalf("ArchiveTagURL: %v", err)
	}
	gotTag, err := ExtractRefFromArchiveURL(tagURL, "bsikar/fw-rpc")
	if err != nil || gotTag != "v0.2.1-rc.1" {
		t.Fatalf("ExtractRefFromArchiveURL tag: got=%q err=%v", gotTag, err)
	}

	sha := strings.Repeat("b", 40)
	commitURL, err := ArchiveCommitURL("bsikar/ra8-emulator", sha)
	if err != nil {
		t.Fatalf("ArchiveCommitURL: %v", err)
	}
	gotSHA, err := ExtractRefFromArchiveURL(commitURL, "bsikar/ra8-emulator")
	if err != nil || gotSHA != sha {
		t.Fatalf("ExtractRefFromArchiveURL sha: got=%q err=%v", gotSHA, err)
	}

	badArchiveCases := []struct {
		raw  string
		repo string
	}{
		{tagURL, "other/fw-rpc"},
		{"://bad-url", "bsikar/fw-rpc"},
		{"http://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz", "bsikar/fw-rpc"},
		{"https://evil.example/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz", "bsikar/fw-rpc"},
		{"https://user@github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz", "bsikar/fw-rpc"},
		{"https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz?x=1", "bsikar/fw-rpc"},
		{"https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz#frag", "bsikar/fw-rpc"},
		{"https://github.com/bsikar/fw-rpc/archive/refs/tags/notsemver.tar.gz", "bsikar/fw-rpc"},
		{"https://github.com/bsikar/fw-rpc/archive/notasha.tar.gz", "bsikar/fw-rpc"},
		{"https://github.com/bsikar/other/archive/refs/tags/v0.1.0.tar.gz", "bsikar/fw-rpc"},
	}
	for i, tc := range badArchiveCases {
		if _, err := ExtractRefFromArchiveURL(tc.raw, tc.repo); err == nil {
			t.Fatalf("badArchiveCases[%d] (%q) unexpectedly succeeded", i, tc.raw)
		}
	}
}

func TestPinbotW36ZonFileLexAndEnsureLazy(t *testing.T) {
	tmp := t.TempDir()
	if _, err := ParseZonFile(filepath.Join(tmp, "missing.zon")); err == nil {
		t.Fatal("expected error for missing zon file")
	}
	if _, err := ParseZonFile(tmp); err == nil {
		t.Fatal("expected error for directory zon path")
	}
	badZonPath := filepath.Join(tmp, "bad.zon")
	if err := os.WriteFile(badZonPath, []byte(`"not-a-struct"`), 0o600); err != nil {
		t.Fatalf("write bad.zon: %v", err)
	}
	if _, err := ParseZonFile(badZonPath); err == nil {
		t.Fatal("expected parse error for non-struct root")
	}

	// Rich ZON covering comments, escaped strings, multiline strings, bools, numbers, arrays.
	richZon := `
// line comment
.{
    .name = .demo,
    .version = "1.2.3",
    .fingerprint = 0x1b029be59dd8b316,
    .minimum_zig_version = "0.17.0",
    .paths = .{
        "build.zig",
        \\multiline
        ,
    },
    .dependencies = .{
        .zig_mcp = .{
            .url = "https://github.com/bsikar/zig-mcp/archive/refs/tags/v0.1.0.tar.gz",
            .hash = "zig_mcp-0.1.0-abcdefghijklmnopqrstuvwxyz0123456789AB",
            .lazy = false,
        },
    },
}
`
	m, err := ParseZon(richZon)
	if err != nil || m.Name != "demo" || !m.HasFingerprint || m.Dependencies["zig_mcp"].Lazy {
		t.Fatalf("ParseZon richZon failed: m=%+v err=%v", m, err)
	}
	lazyOut, err := EnsureDependencyLazy(richZon, "zig_mcp")
	if err != nil {
		t.Fatalf("EnsureDependencyLazy: %v", err)
	}
	mLazy, err := ParseZon(lazyOut)
	if err != nil || !mLazy.Dependencies["zig_mcp"].Lazy {
		t.Fatalf("EnsureDependencyLazy did not set lazy=true: m=%+v err=%v", mLazy, err)
	}
	// Already lazy returns unchanged.
	same, err := EnsureDependencyLazy(lazyOut, "zig_mcp")
	if err != nil || same != lazyOut {
		t.Fatalf("EnsureDependencyLazy idempotent failed: err=%v", err)
	}
	if _, err := EnsureDependencyLazy(richZon, "missing_dep"); err == nil {
		t.Fatal("expected error for missing dep in EnsureDependencyLazy")
	}

	for _, bad := range []string{
		`.{ .name = .a } trailing`,
		`.{ .fingerprint = "not-int" }`,
		`.{ .dependencies = "not-struct" }`,
		`.{ .dependencies = .{ .a = "not-struct" } }`,
		`.{ .name = "unterminated`,
	} {
		if _, err := ParseZon(bad); err == nil {
			t.Fatalf("expected ParseZon rejection for %q", bad)
		}
	}
}

func TestPinbotW36GitHubAppParityAndWaveEdgeCases(t *testing.T) {
	// Key file and PEM parsing edge cases.
	tmp := t.TempDir()
	if _, err := loadPrivateKeyFile(filepath.Join(tmp, "missing.pem")); err == nil {
		t.Fatal("expected error for missing pem")
	}
	if _, err := loadPrivateKeyFile(tmp); err == nil {
		t.Fatal("expected error for dir pem")
	}
	pemPKCS8 := w36GenRSAKeyPEM(t, true)
	keyPath := filepath.Join(tmp, "app.pem")
	if err := os.WriteFile(keyPath, pemPKCS8, 0o644); err != nil {
		t.Fatalf("write pem: %v", err)
	}
	if _, err := loadPrivateKeyFile(keyPath); err == nil {
		t.Fatal("expected error for 0644 non-private pem")
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatalf("chmod pem: %v", err)
	}
	if _, err := loadPrivateKeyFile(keyPath); err != nil {
		t.Fatalf("loadPrivateKeyFile valid PKCS8: %v", err)
	}
	if _, err := parsePrivateKeyPEM([]byte("not a pem")); err == nil {
		t.Fatal("expected error for non-PEM bytes")
	}
	if _, err := parsePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("junk")})); err == nil {
		t.Fatal("expected error for corrupt key bytes")
	}

	// API URL validation.
	for _, badURL := range []string{
		"://bad",
		"http://api.github.com",
		"https://user@api.github.com",
		"https://api.github.com?q=1",
		"https://api.github.com#frag",
	} {
		if _, err := validateGitHubAPIURL(badURL, false); err == nil {
			t.Fatalf("expected validateGitHubAPIURL error for %q", badURL)
		}
	}
	if _, err := validateGitHubAPIURL("https://api.github.com", false); err != nil {
		t.Fatalf("valid API URL rejected: %v", err)
	}

	// NewAppTokenSource validation + concurrent MintToken caching under -race.
	if _, err := NewAppTokenSource(AppConfig{}); err == nil {
		t.Fatal("expected error for empty AppTokenConfig")
	}
	var mintCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mintCalls.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"ghs_w36_test_token","expires_at":"2099-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()

	src, err := NewAppTokenSource(AppConfig{
		AppID:          "12345",
		InstallationID: 67890,
		PrivateKeyPEM:  pemPKCS8,
		APIBaseURL:     srv.URL,
		AllowCustomURL: true,
		HTTPClient:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewAppTokenSource: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, _, err := src.MintToken(context.Background(), []string{"ra8-firmware"}, map[string]string{"contents": "write"})
			if err != nil || tok != "ghs_w36_test_token" {
				t.Errorf("MintToken failed: tok=%q err=%v", tok, err)
			}
		}()
	}
	wg.Wait()
	if mintCalls.Load() < 1 {
		t.Fatal("expected at least 1 mint call")
	}

	// NewHTTPClientGitHub validation.
	if _, err := NewHTTPClientGitHub("http://api.github.com", false, nil, "", nil); err == nil {
		t.Fatal("expected error for insecure HTTP API URL")
	}
	if _, err := NewHTTPClientGitHub("https://api.github.com", false, nil, "static-tok", nil); err != nil {
		t.Fatalf("expected static-token NewHTTPClientGitHub success: %v", err)
	}

	// ExecRunner real command success and failure.
	if out, err := (ExecRunner{}).Run(context.Background(), tmp, "sh", "-c", "echo ok"); err != nil || strings.TrimSpace(out) != "ok" {
		t.Fatalf("ExecRunner ok: out=%q err=%v", out, err)
	}
	if _, err := (ExecRunner{}).Run(context.Background(), tmp, "sh", "-c", "echo fail >&2; exit 2"); err == nil {
		t.Fatal("expected ExecRunner failure")
	}

	// DispatchSiliconParity validation errors and dry-run.
	sha := strings.Repeat("c", 40)
	validHash := "ra8_target_model-0.1.0-abcdefghijklmnopqrstuvwxyz0123456789AB"
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{TargetModelSHA: "bad"}); err == nil {
		t.Fatal("expected bad sha error")
	}
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{TargetModelSHA: sha, TargetModelZigHash: "bad"}); err == nil {
		t.Fatal("expected bad hash error")
	}
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA:     sha,
		TargetModelZigHash: "fw_rpc-0.1.0-abcdefghijklmnopqrstuvwxyz0123456789AB",
	}); err == nil {
		t.Fatal("expected wrong prefix error")
	}
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA: sha, TargetModelZigHash: validHash, PRNumber: -1,
	}); err == nil {
		t.Fatal("expected negative PR error")
	}
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA: sha, TargetModelZigHash: validHash, DryRun: false, GitHub: nil,
	}); err == nil {
		t.Fatal("expected nil GitHub error for live dispatch")
	}
	pRes, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA: sha, TargetModelZigHash: validHash, PRNumber: 12, DryRun: true,
	})
	if err != nil || !pRes.DryRun || pRes.Dispatched || pRes.Inputs["pr_number"] != "12" {
		t.Fatalf("DispatchSiliconParity dry-run: res=%+v err=%v", pRes, err)
	}

	// loadEmulatorManifest error branches and dedupeStrings.
	if _, err := loadEmulatorManifest(context.Background(), Wave2Request{}); err == nil {
		t.Fatal("expected error when neither EmulatorZonPath nor GitHub provided")
	}
	deduped := dedupeStrings([]string{"a", "b", "a", "c", "b"})
	if len(deduped) != 3 || deduped[0] != "a" || deduped[1] != "b" || deduped[2] != "c" {
		t.Fatalf("dedupeStrings unexpected: %v", deduped)
	}

	// CheckDiamondPins violation coverage.
	empty := ZonManifest{Dependencies: map[string]ZonDependency{}}
	fwBad := ZonManifest{Dependencies: map[string]ZonDependency{
		EmulatorDepName: {Name: EmulatorDepName},
		ZigMCPDepName:   {Name: ZigMCPDepName},
	}}
	emuBad := ZonManifest{Dependencies: map[string]ZonDependency{
		ZigMCPDepName: {Name: ZigMCPDepName, Lazy: false},
	}}
	harnessBad := ZonManifest{Dependencies: map[string]ZonDependency{
		ZigMCPDepName: {Name: ZigMCPDepName},
	}}
	rep := CheckDiamondPins(DiamondInput{Firmware: fwBad, Emulator: emuBad, Harness: &harnessBad, Leaves: []ZonManifest{empty}})
	if rep.OK || len(rep.Violations) < 5 {
		t.Fatalf("expected multiple diamond violations, got %+v", rep)
	}

	// RunWave1 error branches.
	if _, err := RunWave1(context.Background(), Wave1Request{LeafRepo: "bsikar/nope", Tag: "v0.1.0"}); err == nil {
		t.Fatal("expected unknown leaf repo error")
	}
	if _, err := RunWave1(context.Background(), Wave1Request{LeafRepo: "bsikar/fw-rpc", Tag: "v0.1.0", DryRun: false}); err == nil {
		t.Fatal("expected missing EmulatorDir error")
	}
	if _, err := RunWave1(context.Background(), Wave1Request{
		LeafRepo: "bsikar/fw-rpc", Tag: "v0.1.0", EmulatorDir: tmp,
		Runner: w36FailRunner{err: errors.New("fetch failed")},
	}); err == nil {
		t.Fatal("expected runner error")
	}
}

type w36FailRunner struct{ err error }

func (f w36FailRunner) Run(_ context.Context, _, _ string, _ ...string) (string, error) {
	return "", f.err
}

func FuzzPinbotParseZonW36(f *testing.F) {
	f.Add(`.{ .name = .fw_rpc, .version = "0.1.0", .fingerprint = 0x1b029be59dd8b316, .dependencies = .{} }`)
	f.Add(`.{ .dependencies = .{ .a = .{ .url = "x", .lazy = true } } }`)
	f.Add("")
	f.Add(`// comment`)

	f.Fuzz(func(t *testing.T, src string) {
		if len(src) > 8192 {
			return
		}
		_, _ = ParseZon(src)
	})
}

func FuzzPinbotExtractRefW36(f *testing.F) {
	f.Add("https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz", "bsikar/fw-rpc")
	f.Add("https://github.com/bsikar/ra8-emulator/archive/"+strings.Repeat("a", 40)+".tar.gz", "bsikar/ra8-emulator")
	f.Add("http://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz", "bsikar/fw-rpc")

	f.Fuzz(func(t *testing.T, rawURL, repo string) {
		ref, err := ExtractRefFromArchiveURL(rawURL, repo)
		if err == nil && ref == "" {
			t.Fatalf("ExtractRefFromArchiveURL returned empty ref without error for %q", rawURL)
		}
	})
}

func TestPinbotW36HTTPClientGitHubPaths(t *testing.T) {
	ctx := context.Background()

	// Nil client / bad slug / missing token source errors.
	var nilGH *HTTPClientGitHub
	if _, err := nilGH.FetchFileAtRef(ctx, "bsikar/ra8-emulator", "build.zig.zon", "dev"); err == nil {
		t.Fatal("expected nil client FetchFileAtRef error")
	}
	if _, err := nilGH.UpsertRollingPR(ctx, RollingPRRequest{Repo: "bsikar/ra8-emulator"}); err == nil {
		t.Fatal("expected nil client UpsertRollingPR error")
	}
	if err := nilGH.DispatchWorkflow(ctx, "bsikar/ra8-emulator", "ci.yml", "dev", nil); err == nil {
		t.Fatal("expected nil client DispatchWorkflow error")
	}

	noTokClient, err := NewHTTPClientGitHub("https://api.github.com", false, nil, "", nil)
	if err != nil {
		t.Fatalf("NewHTTPClientGitHub noTok: %v", err)
	}
	if _, err := noTokClient.FetchFileAtRef(ctx, "bad-slug", "a", "dev"); err == nil {
		t.Fatal("expected bad slug error")
	}
	if _, err := noTokClient.FetchFileAtRef(ctx, "bsikar/ra8-emulator", "a", "dev"); err == nil {
		t.Fatal("expected missing token error")
	}
	if _, err := noTokClient.UpsertRollingPR(ctx, RollingPRRequest{Repo: "bad-slug"}); err == nil {
		t.Fatal("expected bad slug UpsertRollingPR error")
	}
	if err := noTokClient.DispatchWorkflow(ctx, "bad-slug", "ci.yml", "dev", nil); err == nil {
		t.Fatal("expected bad slug DispatchWorkflow error")
	}

	var mode atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/contents/"):
			switch mode.Load() {
			case 0:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"encoding":"base64","content":"aGVsbG8gd29ybGQ="}`))
			case 1:
				w.WriteHeader(http.StatusNotFound)
			case 2:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"encoding":"utf-8","content":"plain"}`))
			case 3:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"encoding":"base64","content":"!!!not-b64!!!"}`))
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{invalid-json`))
			}
		case strings.HasSuffix(r.URL.Path, "/pulls") && r.Method == http.MethodGet:
			switch mode.Load() {
			case 10:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`[]`))
			case 11:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`[{"number":77,"html_url":"https://github.com/bsikar/ra8-emulator/pull/77"}]`))
			case 12:
				w.WriteHeader(http.StatusInternalServerError)
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`not-json`))
			}
		case strings.HasSuffix(r.URL.Path, "/pulls") && r.Method == http.MethodPost:
			if mode.Load() == 10 {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"number":88,"html_url":"https://github.com/bsikar/ra8-emulator/pull/88"}`))
			} else {
				w.WriteHeader(http.StatusUnprocessableEntity)
			}
		case strings.Contains(r.URL.Path, "/pulls/77") && r.Method == http.MethodPatch:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"number":77}`))
		case strings.HasSuffix(r.URL.Path, "/dispatches"):
			if mode.Load() == 20 {
				w.WriteHeader(http.StatusNoContent)
			} else {
				w.WriteHeader(http.StatusForbidden)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	gh, err := NewHTTPClientGitHub(srv.URL, true, nil, "tok-w36", srv.Client())
	if err != nil {
		t.Fatalf("NewHTTPClientGitHub tls: %v", err)
	}

	// FetchFileAtRef success + 4 error branches.
	mode.Store(0)
	got, err := gh.FetchFileAtRef(ctx, "bsikar/ra8-emulator", "build.zig.zon", "dev")
	if err != nil || got != "hello world" {
		t.Fatalf("FetchFileAtRef ok: got=%q err=%v", got, err)
	}
	for _, m := range []int32{1, 2, 3, 4} {
		mode.Store(m)
		if _, err := gh.FetchFileAtRef(ctx, "bsikar/ra8-emulator", "build.zig.zon", "dev"); err == nil {
			t.Fatalf("expected FetchFileAtRef error for mode %d", m)
		}
	}

	// UpsertRollingPR create, patch, HTTP 500, and bad JSON.
	req := RollingPRRequest{
		Repo:  "bsikar/ra8-emulator",
		Head:  "pinbot/rolling",
		Base:  "dev",
		Title: "pinbot: update pins",
		Body:  "automated pin update",
	}
	mode.Store(10)
	resCreate, err := gh.UpsertRollingPR(ctx, req)
	if err != nil || !resCreate.Created || resCreate.Number != 88 {
		t.Fatalf("UpsertRollingPR create: res=%+v err=%v", resCreate, err)
	}
	mode.Store(11)
	resPatch, err := gh.UpsertRollingPR(ctx, req)
	if err != nil || resPatch.Created || resPatch.Number != 77 {
		t.Fatalf("UpsertRollingPR patch: res=%+v err=%v", resPatch, err)
	}
	for _, m := range []int32{12, 13} {
		mode.Store(m)
		if _, err := gh.UpsertRollingPR(ctx, req); err == nil {
			t.Fatalf("expected UpsertRollingPR error for mode %d", m)
		}
	}

	// DispatchWorkflow 204 and 403.
	mode.Store(20)
	if err := gh.DispatchWorkflow(ctx, "bsikar/ra8-emulator", "parity.yml", "dev", map[string]string{"sha": "abc"}); err != nil {
		t.Fatalf("DispatchWorkflow 204: %v", err)
	}
	mode.Store(21)
	if err := gh.DispatchWorkflow(ctx, "bsikar/ra8-emulator", "parity.yml", "dev", nil); err == nil {
		t.Fatal("expected DispatchWorkflow 403 error")
	}
}
