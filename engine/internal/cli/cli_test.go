// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func captureOutput(t *testing.T, fn func()) (string, string) {
	t.Helper()
	origOut, origErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	defer func() {
		os.Stdout, os.Stderr = origOut, origErr
	}()

	fn()

	_ = wOut.Close()
	_ = wErr.Close()
	var outBuf, errBuf bytes.Buffer
	_, _ = outBuf.ReadFrom(rOut)
	_, _ = errBuf.ReadFrom(rErr)
	_ = rOut.Close()
	_ = rErr.Close()
	return outBuf.String(), errBuf.String()
}

func TestVersionSubcommandAndFlags(t *testing.T) {
	origVer, origCommit := BuildVersion, BuildCommit
	t.Cleanup(func() {
		BuildVersion, BuildCommit = origVer, origCommit
	})
	BuildVersion = "1.2.3-test"
	BuildCommit = "abcdef012345"

	for _, args := range [][]string{{"version"}, {"--version"}, {"-v"}} {
		var rc int
		out, errOut := captureOutput(t, func() {
			rc = run(context.Background(), args)
		})
		if rc != 0 {
			t.Fatalf("run(%v) rc = %d, want 0 (stderr=%q)", args, rc, errOut)
		}
		if !strings.Contains(out, "1.2.3-test") || !strings.Contains(out, "abcdef012345") {
			t.Fatalf("run(%v) stdout = %q, want version and commit", args, out)
		}
	}
}

func TestHelpFlagsPrintUsageAndExitZero(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		wantToken string
	}{
		{"top_level", []string{"--help"}, "usage: ra8-ci"},
		{"report_slow", []string{"report", "slow", "--help"}, "-window"},
		{"cache_server", []string{"cache-server", "--help"}, "-listen"},
		{"cache_dispatch", []string{"cache", "--help"}, "usage: ra8-ci cache"},
		{"cache_prefetch", []string{"cache", "prefetch", "--help"}, "-cache-dir"},
		{"cache_sync", []string{"cache", "sync", "--help"}, "-strict"},
		{"cache_get", []string{"cache", "get", "--help"}, "-sha256"},
		{"cache_put", []string{"cache", "put", "--help"}, "-file"},
		{"cache_metrics", []string{"cache", "metrics", "--help"}, "-url"},
		{"cache_mint_token", []string{"cache", "mint-token", "--help"}, "-scope"},
		{"cache_seed", []string{"cache", "seed", "--help"}, "-seed-dir"},
		{"cache_pkg_get", []string{"cache", "pkg-get", "--help"}, "-pkg"},
		{"cache_artifact_get", []string{"cache", "artifact-get", "--help"}, "-decompress"},
		{"nightly_dispatch", []string{"nightly", "--help"}, "usage: ra8-ci nightly"},
		{"nightly_fuzz", []string{"nightly", "fuzz", "--help"}, "-firmware-dir"},
		{"nightly_triage", []string{"nightly", "triage", "--help"}, "-assignee"},
		{"nightly_soak", []string{"nightly", "soak", "--help"}, "-boards"},
		{"nightly_route_check", []string{"nightly", "route-check", "--help"}, "-overflow-providers"},
		{"pinbot_dispatch", []string{"pin-bot", "--help"}, "usage: ra8-ci pin-bot"},
		{"pinbot_wave1", []string{"pin-bot", "wave1", "--help"}, "-leaf-repo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rc int
			out, errOut := captureOutput(t, func() {
				rc = run(context.Background(), tc.args)
			})
			combined := out + errOut
			if rc != 0 {
				t.Fatalf("run(%v) rc = %d, want 0 (output=%q)", tc.args, rc, combined)
			}
			if strings.Contains(combined, "flag: help requested") {
				t.Fatalf("run(%v) leaked flag.ErrHelp message: %q", tc.args, combined)
			}
			if !strings.Contains(combined, tc.wantToken) {
				t.Fatalf("run(%v) output = %q, want %q", tc.args, combined, tc.wantToken)
			}
		})
	}
}

func TestUsageLineIncludesDoctorMCPURLAndVersion(t *testing.T) {
	u := usageLine()
	if !strings.Contains(u, "doctor [--json] [--mcp-url URL]") {
		t.Fatalf("usageLine missing doctor --mcp-url: %q", u)
	}
	if !strings.Contains(u, "|version|") && !strings.HasSuffix(u, "|version") {
		t.Fatalf("usageLine missing version command: %q", u)
	}
}

func TestConfiguredRepositoryErrorHasNoDuplicateTypo(t *testing.T) {
	for _, k := range []string{"RA8_CI_REPOSITORY", "GITHUB_REPOSITORY"} {
		if prev, had := os.LookupEnv(k); had {
			t.Cleanup(func() { _ = os.Setenv(k, prev) })
			_ = os.Unsetenv(k)
		} else {
			t.Cleanup(func() { _ = os.Unsetenv(k) })
		}
	}
	_, err := configuredRepository()
	if err == nil {
		t.Fatal("expected error when repository env vars are unset")
	}
	if strings.Contains(err.Error(), "deprecated RA8_CI_REPOSITORY") {
		t.Fatalf("duplicate deprecated clause still present: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "RA8_CI_REPOSITORY") || !strings.Contains(err.Error(), "GITHUB_REPOSITORY") {
		t.Fatalf("unexpected error string: %q", err.Error())
	}
}
