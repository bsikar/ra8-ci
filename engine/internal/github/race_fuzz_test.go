// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writeTempRSAPrivateKey(t *testing.T, mode os.FileMode) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der := x509.MarshalPKCS1PrivateKey(key)
	raw := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})
	p := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(p, raw, mode); err != nil {
		t.Fatalf("write rsa key: %v", err)
	}
	return p
}

func TestGitHubAppInstallationConcurrentTokenAndKeyHardening(t *testing.T) {
	keyPath := writeTempRSAPrivateKey(t, 0o600)
	privKey, err := loadAppPrivateKey(keyPath)
	if err != nil {
		t.Fatalf("loadAppPrivateKey valid: %v", err)
	}

	if runtime.GOOS != "windows" {
		worldKey := writeTempRSAPrivateKey(t, 0o644)
		_ = os.Chmod(worldKey, 0o644)
		if _, err := loadAppPrivateKey(worldKey); err == nil {
			t.Fatal("loadAppPrivateKey must reject world-readable key")
		}
		link := filepath.Join(t.TempDir(), "link.pem")
		if err := os.Symlink(keyPath, link); err != nil {
			t.Fatal(err)
		}
		if _, err := loadAppPrivateKey(link); err == nil {
			t.Fatal("loadAppPrivateKey must reject symlink")
		}
	}

	// Live mock token endpoint verifying concurrent caching & single mint under -race.
	var mints atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/access_tokens") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mints.Add(1)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      "mock-installation-token-value",
			"expires_at": time.Now().UTC().Add(30 * time.Minute).Format(time.RFC3339),
		})
	}))
	defer srv.Close()

	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	inst := &appInstallation{
		apiURL:         parsed,
		clientID:       "Iv1.testclient",
		installationID: 67890,
		repository:     "ra8-ci",
		permissions:    map[string]string{"checks": "write"},
		key:            privKey,
		client:         appHTTPClient(srv.Client()),
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := inst.accessToken(context.Background())
			if err != nil || tok != "mock-installation-token-value" {
				t.Errorf("concurrent accessToken = (%q,%v)", tok, err)
			}
		}()
	}
	wg.Wait()
	if got := mints.Load(); got != 1 {
		t.Fatalf("expected 1 cached token mint across 8 goroutines, got %d", got)
	}

	// Redirect must be refused by appHTTPClient.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.invalid/steal", http.StatusFound)
	}))
	defer redirSrv.Close()
	rURL, _ := url.Parse(redirSrv.URL)
	redirInst := &appInstallation{
		apiURL:         rURL,
		clientID:       "Iv1.testclient",
		installationID: 67890,
		repository:     "ra8-ci",
		permissions:    map[string]string{"checks": "write"},
		key:            privKey,
		client:         appHTTPClient(redirSrv.Client()),
	}
	if _, err := redirInst.accessToken(context.Background()); err == nil {
		t.Fatal("appInstallation.accessToken must refuse HTTP 302 redirect")
	}

	// validAppAPIOrigin enforces exact api.github.com HTTPS origin.
	if _, err := validAppAPIOrigin(""); err != nil {
		t.Fatalf("default api origin failed: %v", err)
	}
	for _, bad := range []string{"http://api.github.com", "https://api.github.com/v3", "https://evil.invalid", "https://api.github.com?x=1"} {
		if _, err := validAppAPIOrigin(bad); err == nil {
			t.Fatalf("validAppAPIOrigin(%q) must fail", bad)
		}
	}
}

func TestGitHubPolicyExternalIDAndEnvConfigBoundaries(t *testing.T) {
	policy, err := NewPolicy("bsikar", "ra8-ci",
		[]string{"bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main"},
		[]string{"push", "pull_request"},
		[]string{"test"},
		[]string{"ra8-linux"},
	)
	if err != nil {
		t.Fatalf("NewPolicy: %v", err)
	}
	policy.SetPullRequestBaseResolver(func(_ context.Context, _ Job) (string, error) {
		return "main", nil
	})

	goodJob := Job{
		RunnerRequestID: 1001,
		JobID:           "job-1",
		WorkflowRunID:   9001,
		Repository:      "ra8-ci",
		Owner:           "bsikar",
		WorkflowRef:     "bsikar/ra8-ci/.github/workflows/ci.yml@refs/heads/main",
		EventName:       "push",
		DisplayName:     "test",
		Labels:          []string{"ra8-linux"},
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := policy.Allow(context.Background(), goodJob); err != nil {
				t.Errorf("policy.Allow valid job: %v", err)
			}
		}()
	}
	wg.Wait()

	badRepoJob := goodJob
	badRepoJob.Repository = "other-repo"
	if err := policy.Allow(context.Background(), badRepoJob); !errors.Is(err, ErrJobRejected) {
		t.Fatalf("wrong repo err = %v, want ErrJobRejected", err)
	}

	// checkRunExternalID & ExternalIDStandingOf & commitCheckRunPageEndsTheWalk.
	sha := strings.Repeat("a", 40)
	run := TaskCheckRun{Name: "ra8ci / unit", HeadSHA: sha}
	extID, err := checkRunExternalID(run)
	if err != nil || !strings.HasPrefix(extID, externalIDVersion+"-") {
		t.Fatalf("checkRunExternalID = (%q,%v)", extID, err)
	}
	pub := PublishedCheckRun{Name: run.Name, ExternalID: extID}
	if !sameCheckRunExternalID(run, pub) {
		t.Fatal("sameCheckRunExternalID must match derived external ID")
	}
	standing, err := ExternalIDStandingOf(pub, sha)
	if err != nil || !standing.Ours() || standing.String() == "" {
		t.Fatalf("ExternalIDStandingOf = (%v,%v), want Ours", standing, err)
	}
	if !commitCheckRunPageEndsTheWalk(0, 10, 1) || !commitCheckRunPageEndsTheWalk(10, 10, 1) {
		t.Fatal("commitCheckRunPageEndsTheWalk termination check failed")
	}

	// parseEnvironmentInt & parseCheckRunMode boundaries.
	if v, err := parseEnvironmentInt("X", "42", 1, 100); err != nil || v != 42 {
		t.Fatalf("parseEnvironmentInt valid = (%d,%v)", v, err)
	}
	if _, err := parseEnvironmentInt("X", "999", 1, 100); err == nil {
		t.Fatal("parseEnvironmentInt out-of-range must fail")
	}
	if _, err := parseCheckRunMode("invalid-mode", true); err == nil {
		t.Fatal("parseCheckRunMode invalid must fail")
	}
}

func FuzzGitHubOriginExternalIDAndEnvParse(f *testing.F) {
	f.Add("https://api.github.com", "ra8ci / unit", strings.Repeat("a", 40), "42", "shadow")
	f.Add("http://evil.invalid", "", "short", "-1", "bogus")
	f.Add("https://api.github.com:443", "ra8ci-1-00000000000000000000000000000000", strings.Repeat("f", 40), "999999", "live")

	f.Fuzz(func(t *testing.T, origin, name, sha, intVal, mode string) {
		_, _ = validAppAPIOrigin(origin)
		_, _ = checkRunExternalID(TaskCheckRun{Name: name, HeadSHA: sha})
		_, _ = ExternalIDStandingOf(PublishedCheckRun{Name: name, ExternalID: name}, sha)
		_ = lowerHex(sha)
		_, _ = parseEnvironmentInt("F", intVal, 1, 1000)
		_, _ = parseCheckRunMode(mode, true)
	})
}
