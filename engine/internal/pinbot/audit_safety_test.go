// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPinbotNilGuardsAndSafeClientDefaults(t *testing.T) {
	var nilSrc *AppTokenSource
	if _, _, err := nilSrc.MintToken(context.Background(), []string{"ra8-emulator"}, map[string]string{"contents": "read"}); err == nil {
		t.Fatal("expected error for nil AppTokenSource")
	}

	var nilGH *HTTPClientGitHub
	if _, err := nilGH.FetchFileAtRef(context.Background(), "bsikar/ra8-emulator", "build.zig.zon", "dev"); err == nil {
		t.Fatal("expected error for nil HTTPClientGitHub.FetchFileAtRef")
	}
	if _, err := nilGH.UpsertRollingPR(context.Background(), RollingPRRequest{Repo: "bsikar/ra8-emulator"}); err == nil {
		t.Fatal("expected error for nil HTTPClientGitHub.UpsertRollingPR")
	}
	if err := nilGH.DispatchWorkflow(context.Background(), "bsikar/ra8-emulator", "ci.yml", "dev", nil); err == nil {
		t.Fatal("expected error for nil HTTPClientGitHub.DispatchWorkflow")
	}

	gh, err := NewHTTPClientGitHub("https://api.github.com", false, nil, "tok", &http.Client{})
	if err != nil {
		t.Fatalf("NewHTTPClientGitHub: %v", err)
	}
	if gh.client.Timeout <= 0 {
		t.Fatalf("expected non-zero default timeout on safe client, got %v", gh.client.Timeout)
	}
	if _, err := gh.FetchFileAtRef(nil, "bsikar/ra8-emulator", "build.zig.zon", "dev"); err == nil {
		t.Fatal("expected error for nil context on FetchFileAtRef")
	}
	if _, err := gh.UpsertRollingPR(nil, RollingPRRequest{Repo: "bsikar/ra8-emulator"}); err == nil {
		t.Fatal("expected error for nil context on UpsertRollingPR")
	}
	if err := gh.DispatchWorkflow(nil, "bsikar/ra8-emulator", "ci.yml", "dev", nil); err == nil {
		t.Fatal("expected error for nil context on DispatchWorkflow")
	}
}

func TestUpsertRollingPRFailsOnMalformedPRListJSON(t *testing.T) {
	postCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`not-valid-json`))
			return
		}
		postCalled = true
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	gh, err := NewHTTPClientGitHub(srv.URL, true, nil, "tok", srv.Client())
	if err != nil {
		t.Fatalf("NewHTTPClientGitHub: %v", err)
	}
	_, err = gh.UpsertRollingPR(context.Background(), RollingPRRequest{
		Repo:  "bsikar/ra8-firmware",
		Head:  "bot/pin-update",
		Base:  "dev",
		Title: "chore: pin",
		Body:  "body",
	})
	if err == nil {
		t.Fatal("expected decode error on malformed PR list JSON")
	}
	if postCalled {
		t.Fatal("must not create duplicate rolling PR when listing open PRs returned malformed JSON")
	}
}

func TestParseZonDepthLimitAndBoundedRegularFile(t *testing.T) {
	nested := strings.Repeat(".{ .a = ", maxZonDepth+10) + "1" + strings.Repeat(" }", maxZonDepth+10)
	if _, err := ParseZon(nested); err == nil {
		t.Fatal("expected deeply nested ZON input to be rejected")
	}

	dir := t.TempDir()
	oversized := filepath.Join(dir, "big.zig.zon")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte(" "), maxZonFileBytes+32), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseZonFile(oversized); err == nil {
		t.Fatal("expected oversized build.zig.zon file to be rejected")
	}

	if runtime.GOOS != "windows" {
		valid := filepath.Join(dir, "real.zig.zon")
		if err := os.WriteFile(valid, []byte(`. { .name = "demo", .version = "0.1.0" }`), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.zig.zon")
		if err := os.Symlink(valid, link); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseZonFile(link); err == nil {
			t.Fatal("expected symlink build.zig.zon to be rejected")
		}
	}
}

func TestLoadPrivateKeyFileRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires unix permissions")
	}
	dir := t.TempDir()
	realKey := filepath.Join(dir, "real.pem")
	if err := os.WriteFile(realKey, []byte("not-a-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkKey := filepath.Join(dir, "link.pem")
	if err := os.Symlink(realKey, linkKey); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPrivateKeyFile(linkKey); err == nil {
		t.Fatal("expected symlink private key to be rejected")
	}
}
