// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"testing"
)

type stubParityGitHubW41 struct {
	err   error
	calls int
}

func (s *stubParityGitHubW41) FetchFileAtRef(context.Context, string, string, string) (string, error) {
	return "", errors.New("unused")
}

func (s *stubParityGitHubW41) UpsertRollingPR(context.Context, RollingPRRequest) (RollingPRResult, error) {
	return RollingPRResult{}, errors.New("unused")
}

func (s *stubParityGitHubW41) DispatchWorkflow(context.Context, string, string, string, map[string]string) error {
	s.calls++
	return s.err
}

type stubRunnerW41 struct {
	out string
	err error
}

func (r stubRunnerW41) Run(context.Context, string, string, ...string) (string, error) {
	return r.out, r.err
}

func TestPinbotDAGArchiveURLExecRunnerAndParityW41(t *testing.T) {
	if _, ok := LookupLeafByRepo("bsikar/does-not-exist"); ok {
		t.Fatal("LookupLeafByRepo(unknown) = true, want false")
	}
	if _, ok := LookupLeafByDep("unknown_dep"); ok {
		t.Fatal("LookupLeafByDep(unknown) = true, want false")
	}
	if err := ValidateCommitSHA("not-a-sha"); err == nil {
		t.Fatal("ValidateCommitSHA(invalid) expected error")
	}
	if err := ValidateZigHash("bad-hash"); err == nil {
		t.Fatal("ValidateZigHash(invalid) expected error")
	}
	if _, err := ArchiveTagURL("other/repo", "v0.1.0"); err == nil {
		t.Fatal("ArchiveTagURL(wrong owner) expected error")
	}
	if _, err := ArchiveTagURL("bsikar/bad repo!", "v0.1.0"); err == nil {
		t.Fatal("ArchiveTagURL(invalid char) expected error")
	}
	if _, err := ArchiveCommitURL("other/repo", strings.Repeat("a", 40)); err == nil {
		t.Fatal("ArchiveCommitURL(wrong owner) expected error")
	}
	if _, err := ArchiveCommitURL("bsikar/ra8-target-model", "short"); err == nil {
		t.Fatal("ArchiveCommitURL(bad sha) expected error")
	}

	// ExtractRefFromArchiveURL full matrix.
	sha40 := "0123456789abcdef0123456789abcdef01234567"
	tagURL, err := ArchiveTagURL("bsikar/fw-rpc", "v0.1.0")
	if err != nil {
		t.Fatalf("ArchiveTagURL: %v", err)
	}
	if got, err := ExtractRefFromArchiveURL(tagURL, "bsikar/fw-rpc"); err != nil || got != "v0.1.0" {
		t.Fatalf("ExtractRefFromArchiveURL(tag) = %q, %v", got, err)
	}
	commitURL, err := ArchiveCommitURL("bsikar/fw-rpc", sha40)
	if err != nil {
		t.Fatalf("ArchiveCommitURL: %v", err)
	}
	if got, err := ExtractRefFromArchiveURL(commitURL, "bsikar/fw-rpc"); err != nil || got != sha40 {
		t.Fatalf("ExtractRefFromArchiveURL(commit) = %q, %v", got, err)
	}
	badExtractCases := []struct {
		raw  string
		repo string
	}{
		{tagURL, "other/fw-rpc"},
		{"://bad-url", "bsikar/fw-rpc"},
		{"http://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz", "bsikar/fw-rpc"},
		{"https://user@github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz", "bsikar/fw-rpc"},
		{"https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz?x=1", "bsikar/fw-rpc"},
		{"https://github.com/bsikar/fw-rpc/archive/refs/tags/notsemver.tar.gz", "bsikar/fw-rpc"},
		{"https://github.com/bsikar/fw-rpc/archive/notasha.tar.gz", "bsikar/fw-rpc"},
		{"https://github.com/bsikar/other/archive/refs/tags/v0.1.0.tar.gz", "bsikar/fw-rpc"},
	}
	for i, tc := range badExtractCases {
		if _, err := ExtractRefFromArchiveURL(tc.raw, tc.repo); err == nil {
			t.Fatalf("ExtractRefFromArchiveURL bad case %d (%q) unexpectedly succeeded", i, tc.raw)
		}
	}

	// ExecRunner.Run success and failure paths.
	dir := t.TempDir()
	if out, err := (ExecRunner{}).Run(context.Background(), dir, "go", "env", "GOOS"); err != nil || strings.TrimSpace(out) == "" {
		t.Fatalf("ExecRunner.Run(go env GOOS) = %q, %v", out, err)
	}
	if _, err := (ExecRunner{}).Run(context.Background(), dir, "go", "definitely-not-a-go-subcommand-w41"); err == nil {
		t.Fatal("ExecRunner.Run(invalid subcommand) expected error")
	}

	// DispatchSiliconParity validation & live dispatch paths.
	validHash := "ra8_target_model-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN"
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{TargetModelSHA: "bad"}); err == nil {
		t.Fatal("DispatchSiliconParity(bad sha) expected error")
	}
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{TargetModelSHA: sha40, TargetModelZigHash: "bad"}); err == nil {
		t.Fatal("DispatchSiliconParity(bad hash) expected error")
	}
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA:     sha40,
		TargetModelZigHash: "fw_rpc-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN",
	}); err == nil {
		t.Fatal("DispatchSiliconParity(wrong prefix) expected error")
	}
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA:     sha40,
		TargetModelZigHash: validHash,
		PRNumber:           -1,
	}); err == nil {
		t.Fatal("DispatchSiliconParity(negative pr) expected error")
	}
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA:     sha40,
		TargetModelZigHash: validHash,
		PRNumber:           7,
		DryRun:             false,
	}); err == nil {
		t.Fatal("DispatchSiliconParity(nil GitHub) expected error")
	}
	ghErr := &stubParityGitHubW41{err: errors.New("dispatch 500")}
	if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA:     sha40,
		TargetModelZigHash: validHash,
		PRNumber:           7,
		GitHub:             ghErr,
	}); err == nil {
		t.Fatal("DispatchSiliconParity(github error) expected error")
	}
	ghOK := &stubParityGitHubW41{}
	res, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
		TargetModelSHA:     sha40,
		TargetModelZigHash: validHash,
		PRNumber:           7,
		GitHub:             ghOK,
	})
	if err != nil || !res.Dispatched || ghOK.calls != 1 {
		t.Fatalf("DispatchSiliconParity(live ok) = %+v, err=%v, calls=%d", res, err, ghOK.calls)
	}

	// dedupeStrings and RunWave1 error doors.
	got := dedupeStrings([]string{"a", "b", "a", "b", "c"})
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("dedupeStrings = %v", got)
	}
	if _, err := RunWave1(context.Background(), Wave1Request{LeafRepo: "bsikar/unknown", Tag: "v0.1.0"}); err == nil {
		t.Fatal("RunWave1(unknown leaf) expected error")
	}
	if _, err := RunWave1(context.Background(), Wave1Request{LeafRepo: "bsikar/fw-rpc", Tag: "not-semver"}); err == nil {
		t.Fatal("RunWave1(bad tag) expected error")
	}
	if _, err := RunWave1(context.Background(), Wave1Request{LeafRepo: "bsikar/fw-rpc", Tag: "v0.1.0", DryRun: false}); err == nil {
		t.Fatal("RunWave1(empty EmulatorDir) expected error")
	}
	if _, err := RunWave1(context.Background(), Wave1Request{
		LeafRepo:    "bsikar/fw-rpc",
		Tag:         "v0.1.0",
		EmulatorDir: dir,
		Runner:      stubRunnerW41{err: errors.New("zig fetch failed")},
	}); err == nil {
		t.Fatal("RunWave1(runner error) expected error")
	}
}

func TestPinbotPrivateKeyHTTPClientAndZonLexerW41(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
	})

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "app.pem")
	if err := os.WriteFile(keyFile, rsaPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(app.pem): %v", err)
	}
	loaded, err := loadPrivateKeyFile(keyFile)
	if err != nil || loaded == nil {
		t.Fatalf("loadPrivateKeyFile(valid) = %v, %v", loaded, err)
	}

	pubFile := filepath.Join(dir, "world.pem")
	if err := os.WriteFile(pubFile, rsaPEM, 0o644); err != nil {
		t.Fatalf("WriteFile(world.pem): %v", err)
	}
	if _, err := loadPrivateKeyFile(pubFile); err == nil {
		t.Fatal("loadPrivateKeyFile(0644) expected error")
	}
	if _, err := loadPrivateKeyFile(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("loadPrivateKeyFile(missing) expected error")
	}
	if _, err := parsePrivateKeyPEM(nil); err == nil {
		t.Fatal("parsePrivateKeyPEM(nil) expected error")
	}
	if _, err := parsePrivateKeyPEM([]byte("not-pem-data")); err == nil {
		t.Fatal("parsePrivateKeyPEM(garbage) expected error")
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})
	if _, err := parsePrivateKeyPEM(ecPEM); err == nil {
		t.Fatal("parsePrivateKeyPEM(ecdsa) expected error")
	}

	// validateGitHubAPIURL matrix.
	if u, err := validateGitHubAPIURL("", false); err != nil || u.String() != "https://api.github.com" {
		t.Fatalf("validateGitHubAPIURL(empty) = %v, %v", u, err)
	}
	if _, err := validateGitHubAPIURL("ftp://api.github.com", true); err == nil {
		t.Fatal("validateGitHubAPIURL(ftp custom) expected error")
	}
	for _, bad := range []string{
		"http://api.github.com",
		"https://evil.example.invalid",
		"https://api.github.com:8443",
		"https://user@api.github.com",
		"https://api.github.com/v3",
		"https://api.github.com?q=1",
		"https://api.github.com#frag",
	} {
		if _, err := validateGitHubAPIURL(bad, false); err == nil {
			t.Fatalf("validateGitHubAPIURL(%q, false) expected error", bad)
		}
	}

	// newSafeHTTPClient nil seam + non-nil seam redirect refusal.
	c1 := newSafeHTTPClient(nil)
	if c1 == nil || c1.Timeout <= 0 {
		t.Fatalf("newSafeHTTPClient(nil) = %+v", c1)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	defer ts.Close()
	c2 := newSafeHTTPClient(&http.Client{})
	resp, err := c2.Get(ts.URL)
	if err != nil {
		t.Fatalf("safe client Get: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("safe client followed redirect, got %d, want 302", resp.StatusCode)
	}

	// NewAppTokenSource validation + file-backed construction.
	if _, err := NewAppTokenSource(AppConfig{}); err == nil {
		t.Fatal("NewAppTokenSource(empty) expected error")
	}
	if _, err := NewAppTokenSource(AppConfig{AppID: "123", InstallationID: 0}); err == nil {
		t.Fatal("NewAppTokenSource(zero installation) expected error")
	}
	if _, err := NewAppTokenSource(AppConfig{AppID: "123", InstallationID: 456}); err == nil {
		t.Fatal("NewAppTokenSource(missing key) expected error")
	}
	src, err := NewAppTokenSource(AppConfig{
		AppID:          "123",
		InstallationID: 456,
		PrivateKeyFile: keyFile,
		APIBaseURL:     ts.URL,
		AllowCustomURL: true,
		HTTPClient:     ts.Client(),
	})
	if err != nil || src == nil {
		t.Fatalf("NewAppTokenSource(valid file) = %v, %v", src, err)
	}
	if _, err := NewHTTPClientGitHub("ftp://bad.invalid", true, src, "", ts.Client()); err == nil {
		t.Fatal("NewHTTPClientGitHub(bad url) expected error")
	}
	ghClient, err := NewHTTPClientGitHub(ts.URL, true, src, "", ts.Client())
	if err != nil || ghClient == nil {
		t.Fatalf("NewHTTPClientGitHub(valid) = %v, %v", ghClient, err)
	}
	if _, err := ghClient.bearerFor(context.Background(), "not-owner-slash-repo", nil); err == nil {
		t.Fatal("bearerFor(bad repo slug) expected error")
	}

	// ZON lexer/parser + EnsureDependencyLazy + ParseZonFile edges.
	zonSample := `// header comment
.{
    .name = .demo,
    .version = "0.1.0",
    .fingerprint = 0x1b029be59dd8b316,
    .dependencies = .{
        .zig_mcp = .{
            .url = "https://github.com/bsikar/zig-mcp/archive/refs/tags/v0.1.0.tar.gz",
            .hash = "zig_mcp-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN",
            .lazy = false,
        },
        .extra = .{
            .url = "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz",
            .hash = "fw_rpc-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN",
            .escaped = "a\"b\\c\n",
        },
    },
    .paths = .{ "build.zig", "src" },
}
`
	zonPath := filepath.Join(dir, "build.zig.zon")
	if err := os.WriteFile(zonPath, []byte(zonSample), 0o600); err != nil {
		t.Fatalf("WriteFile(zon): %v", err)
	}
	manifest, err := ParseZonFile(zonPath)
	if err != nil {
		t.Fatalf("ParseZonFile(valid): %v", err)
	}
	if _, ok := manifest.Dependencies["zig_mcp"]; !ok {
		t.Fatalf("ParseZonFile missing zig_mcp: %+v", manifest.Dependencies)
	}
	if _, err := ParseZonFile(filepath.Join(dir, "missing.zon")); err == nil {
		t.Fatal("ParseZonFile(missing) expected error")
	}
	updatedZon, err := EnsureDependencyLazy(zonSample, "zig_mcp")
	if err != nil || !strings.Contains(updatedZon, ".lazy = true") {
		t.Fatalf("EnsureDependencyLazy(false->true) err=%v", err)
	}
	if unchanged, err := EnsureDependencyLazy(updatedZon, "zig_mcp"); err != nil || unchanged != updatedZon {
		t.Fatalf("EnsureDependencyLazy(already true) err=%v", err)
	}
	if _, err := EnsureDependencyLazy(zonSample, "absent_dep"); err == nil {
		t.Fatal("EnsureDependencyLazy(absent) expected error")
	}
	for i, badZon := range []string{
		`unterminated "string`,
		`.{ .a = "bad\`,
		`.{ .a = 1`,
		`not-a-struct`,
	} {
		if _, err := ParseZon(badZon); err == nil {
			t.Fatalf("ParseZon(bad %d) unexpectedly succeeded", i)
		}
	}
}

func TestPinbotConcurrentRaceW41(t *testing.T) {
	tagURL, _ := ArchiveTagURL("bsikar/fw-rpc", "v0.1.0")
	sha40 := "0123456789abcdef0123456789abcdef01234567"
	validHash := "ra8_target_model-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN"
	zon := `.{ .name = .x, .dependencies = .{ .fw_rpc = .{ .url = "https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz", .hash = "fw_rpc-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN" } } }`

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				if ref, err := ExtractRefFromArchiveURL(tagURL, "bsikar/fw-rpc"); err != nil || ref != "v0.1.0" {
					t.Errorf("worker %d iter %d ExtractRefFromArchiveURL: %q %v", worker, i, ref, err)
					return
				}
				if _, err := DispatchSiliconParity(context.Background(), SiliconParityRequest{
					TargetModelSHA:     sha40,
					TargetModelZigHash: validHash,
					PRNumber:           worker + i,
					DryRun:             true,
				}); err != nil {
					t.Errorf("worker %d iter %d DispatchSiliconParity: %v", worker, i, err)
					return
				}
				_, _ = ParseZon(zon)
				_ = dedupeStrings([]string{"a", "b", "a"})
			}
		}(g)
	}
	wg.Wait()
}

func FuzzPinbotArchiveURLZonAndRepoW41(f *testing.F) {
	f.Add("https://github.com/bsikar/fw-rpc/archive/refs/tags/v0.1.0.tar.gz", "bsikar/fw-rpc", `.{ .name = .a, .dependencies = .{} }`)
	f.Add("http://evil.invalid/archive/abc.tar.gz", "other/repo", `// comment\n.{ .x = "esc\"\\" }`)
	f.Add("", "", `unterminated "`)

	f.Fuzz(func(t *testing.T, rawURL, repo, zonText string) {
		_, _ = ExtractRefFromArchiveURL(rawURL, repo)
		_ = validateRepoSlug(repo)
		_, _ = ParseZon(zonText)
		_, _ = EnsureDependencyLazy(zonText, "zig_mcp")
	})
}
