// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package fuzz

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFuzzTriageAndDiscoveryW31(t *testing.T) {
	t.Parallel()

	faultCases := map[string]string{
		"HardFault at 0x02001000":            "HardFault",
		"MemManage violation":                "MemManage",
		"BusFault precise":                   "BusFault",
		"UsageFault undefined insn":          "UsageFault",
		"ERROR: AddressSanitizer heap-oob":   "AddressSanitizer",
		"panic: index out of bounds":         "Panic",
		"assertion failed in parser.zig:12":  "Assertion",
		"reached unreachable code":           "Assertion",
		"received SIGSEGV":                   "SIGSEGV",
		"Segmentation fault (core dumped)":   "SIGSEGV",
		"received SIGABRT":                   "SIGABRT",
		"process aborted":                    "SIGABRT",
		"fuzz crash reproduced":              "FuzzCrash",
		"crash detected on input":            "FuzzCrash",
		"normal log line without error code": "",
	}
	for line, want := range faultCases {
		if got := classifyFaultLine(line); got != want {
			t.Fatalf("classifyFaultLine(%q)=%q, want %q", line, got, want)
		}
	}

	if got := firstNonEmptyLine("\n  \n  first line \nsecond"); got != "first line" {
		t.Fatalf("firstNonEmptyLine=%q", got)
	}
	if got := firstNonEmptyLine("   \n\t\n"); got != "" {
		t.Fatalf("expected empty firstNonEmptyLine, got %q", got)
	}

	// Non-zero exit with no recognized fault uses firstNonEmptyLine fallback.
	art, ok, err := ParseCrash("parser", TargetFirmwareZig, "bsikar/ra8-firmware", strings.Repeat("a", 40), "run-1", 1, "\n  custom crash line\n", "", "")
	if err != nil || !ok || art.FaultKind != "NonZeroExit" || art.SummaryLine != "custom crash line" {
		t.Fatalf("unexpected fallback ParseCrash: ok=%v err=%v art=%+v", ok, err, art)
	}
	// Empty log with non-zero exit falls back to exit status message.
	artEmpty, ok, err := ParseCrash("parser", TargetFirmwareZig, "bsikar/ra8-firmware", "", "", 2, "   ", "", "")
	if err != nil || !ok || !strings.Contains(artEmpty.SummaryLine, "status 2") {
		t.Fatalf("unexpected empty log ParseCrash: ok=%v err=%v art=%+v", ok, err, artEmpty)
	}

	// discoverCrashFiles and readBoundedArtifact.
	tmp := t.TempDir()
	if r, tr, err := discoverCrashFiles(filepath.Join(tmp, "nonexistent")); err != nil || r != "" || tr != "" {
		t.Fatalf("missing dir discoverCrashFiles: r=%q tr=%q err=%v", r, tr, err)
	}
	if err := os.Mkdir(filepath.Join(tmp, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		".hidden":           "ignore",
		"crash-raw.bin":     "raw",
		"minimized-001.bin": "min",
		"trace.ra8trace":    "trace-bytes",
	} {
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	repro, trace, err := discoverCrashFiles(tmp)
	if err != nil || filepath.Base(repro) != "minimized-001.bin" || filepath.Base(trace) != "trace.ra8trace" {
		t.Fatalf("discoverCrashFiles got repro=%q trace=%q err=%v", repro, trace, err)
	}
	if _, err := readBoundedArtifact(filepath.Join(tmp, "subdir")); err == nil {
		t.Fatal("expected error reading directory artifact")
	}
	if _, err := readBoundedArtifact(filepath.Join(tmp, "missing")); err == nil {
		t.Fatal("expected error reading missing artifact")
	}
}

func TestFuzzCorpusAndRunnerW31(t *testing.T) {
	t.Parallel()

	if _, err := NewLocalCorpusStore("   "); err == nil {
		t.Fatal("expected error for empty corpus root")
	}
	if _, err := sanitizeCorpusKey("  ../weird/target:1  "); err == nil {
		t.Fatal("expected error for traversal/colon corpus key")
	}
	if _, err := sanitizeCorpusKey("..."); err == nil {
		t.Fatal("expected error for punctuation-only key")
	}
	if got, err := sanitizeCorpusKey("usb/parser-v1"); err != nil || got != "usb_parser-v1" {
		t.Fatalf("unexpected sanitized key: %q err=%v", got, err)
	}

	tmp := t.TempDir()
	store, err := NewLocalCorpusStore(filepath.Join(tmp, "corpus"))
	if err != nil {
		t.Fatal(err)
	}
	store.MaxSeeds = 2
	store.MaxSeedBytes = 4096
	if store.seedCap() != 4096 {
		t.Fatalf("unexpected seedCap: %d", store.seedCap())
	}

	localDir := filepath.Join(tmp, "local")
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, seed := range []struct{ name, body string }{
		{"s1.bin", "seed-one"},
		{"s2.bin", "seed-two"},
		{"s3.bin", "seed-three"},
		{"empty.bin", ""},
	} {
		if err := os.WriteFile(filepath.Join(localDir, seed.name), []byte(seed.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pushStats, err := store.Push(context.Background(), "usb/parser", localDir)
	if err != nil || pushStats.PushedFiles != 3 || pushStats.PrunedFiles != 1 {
		t.Fatalf("unexpected Push stats: %+v err=%v", pushStats, err)
	}
	pullDir := filepath.Join(tmp, "pulled")
	pullStats, err := store.Pull(context.Background(), "usb/parser", pullDir)
	if err != nil || pullStats.PulledFiles != 2 {
		t.Fatalf("unexpected Pull stats: %+v err=%v", pullStats, err)
	}

	// buildCommand coverage.
	if _, _, err := buildCommand(TargetSpec{}, localDir, tmp); err == nil {
		t.Fatal("expected missing target name error")
	}
	if _, _, err := buildCommand(TargetSpec{Name: "x", Kind: "other"}, localDir, tmp); err == nil {
		t.Fatal("expected unsupported kind error")
	}
	prog, args, err := buildCommand(TargetSpec{
		Name:      "fw",
		Kind:      TargetFirmwareZig,
		Duration:  5 * time.Second,
		ExtraArgs: []string{"--summary", "all"},
	}, localDir, tmp)
	if err != nil || prog != "zig" || len(args) < 6 {
		t.Fatalf("unexpected zig buildCommand: prog=%q args=%v err=%v", prog, args, err)
	}
	prog, args, err = buildCommand(TargetSpec{
		Name:      "emu",
		Kind:      TargetEmulator,
		Duration:  10 * time.Second,
		ExtraArgs: []string{"--seed=1"},
	}, localDir, tmp)
	if err != nil || prog != "ra8_emulator" || len(args) < 7 {
		t.Fatalf("unexpected emu buildCommand: prog=%q args=%v err=%v", prog, args, err)
	}

	// execCmdExecutor.Run: valid binary ("go version"), missing binary, and expired deadline.
	execr := execCmdExecutor{}
	res, err := execr.Run(context.Background(), tmp, "go", []string{"version"})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "go version") {
		t.Fatalf("execCmdExecutor go version failed: res=%+v err=%v", res, err)
	}
	if _, err := execr.Run(context.Background(), tmp, filepath.Join(tmp, "no-such-cmd"), nil); err == nil {
		t.Fatal("expected missing command error")
	}
	expiredCtx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	toRes, err := execr.Run(expiredCtx, tmp, "go", []string{"version"})
	if err != nil || !toRes.TimedOut || toRes.ExitCode != 124 {
		t.Fatalf("expected timeout result, got res=%+v err=%v", toRes, err)
	}

	// Runner.Run validation branches.
	var nilRunner *Runner
	if _, err := nilRunner.Run(context.Background(), RunConfig{}); err == nil {
		t.Fatal("expected nil runner error")
	}
	if _, err := (&Runner{Corpus: store}).Run(context.Background(), RunConfig{}); err == nil {
		t.Fatal("expected empty targets error")
	}
}

func TestFuzzYouTrackAndHelpersW31(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{"", "ftp://example.com", "http://youtrack.example.com", "https://"} {
		if _, err := validateYouTrackURL(bad); err == nil {
			t.Fatalf("validateYouTrackURL accepted %q", bad)
		}
	}
	if _, err := validateYouTrackURL("http://127.0.0.1:8080/yt/"); err != nil {
		t.Fatalf("loopback HTTP should pass: %v", err)
	}
	if _, err := validateYouTrackURL("https://youtrack.example.com"); err != nil {
		t.Fatalf("HTTPS should pass: %v", err)
	}

	if _, err := NewYouTrackClient(YouTrackConfig{BaseURL: "https://youtrack.example.com"}); err == nil {
		t.Fatal("expected missing project error")
	}
	if _, err := NewYouTrackClient(YouTrackConfig{BaseURL: "https://youtrack.example.com", Project: "RA8EMU"}); err == nil {
		t.Fatal("expected missing token error when not dry-run")
	}

	// ytCustomField.valueName branches.
	if got := (ytCustomField{Value: json.RawMessage(`{"name":"Open"}`)}).valueName(); got != "Open" {
		t.Fatalf("single valueName=%q", got)
	}
	if got := (ytCustomField{Value: json.RawMessage(`[{"name":"In Progress"}]`)}).valueName(); got != "In Progress" {
		t.Fatalf("multi valueName=%q", got)
	}
	if got := (ytCustomField{Value: json.RawMessage(`123`)}).valueName(); got != "" {
		t.Fatalf("invalid valueName=%q", got)
	}

	// Dry-run and nil client / empty signature guards.
	var nilClient *YouTrackClient
	if _, err := nilClient.FileOrUpdateCrash(context.Background(), CrashArtifact{Signature: "abc"}); err == nil {
		t.Fatal("expected nil client error")
	}
	dry, err := NewYouTrackClient(YouTrackConfig{BaseURL: "https://youtrack.example.com", Project: "RA8EMU", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dry.FileOrUpdateCrash(context.Background(), CrashArtifact{}); err == nil {
		t.Fatal("expected empty signature error")
	}
	dryRes, err := dry.FileOrUpdateCrash(context.Background(), CrashArtifact{
		Signature:       "deadbeef",
		ReproducerPath:  "/tmp/r.bin",
		ReproducerBytes: []byte{1, 2, 3},
		TracePath:       ".",
		TraceBytes:      []byte{4, 5},
	})
	if err != nil || dryRes.Action != "dry-run" || len(dryRes.Attachments) != 2 || dryRes.Attachments[1] != "crash.ra8trace" {
		t.Fatalf("unexpected dry-run result: %+v err=%v", dryRes, err)
	}

	// Live httptest error path (HTTP 500) + formatBugDescription truncation + truncateOneLine.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer srv.Close()
	live, err := NewYouTrackClient(YouTrackConfig{BaseURL: srv.URL, Project: "RA8EMU", Token: "tok-test", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := live.FileOrUpdateCrash(context.Background(), CrashArtifact{Signature: "sig123"}); err == nil {
		t.Fatal("expected HTTP 500 error from FileOrUpdateCrash")
	}

	desc := formatBugDescription(CrashArtifact{
		Signature:  "sig123",
		TargetName: "usb",
		TargetKind: TargetEmulator,
		Repo:       "bsikar/ra8-emulator",
		CommitSHA:  strings.Repeat("b", 40),
		RunID:      "run-42",
		FaultKind:  "HardFault",
		Frames:     []string{"#0 foo.zig:10"},
		RawLog:     strings.Repeat("x", 5000),
	})
	if !strings.Contains(desc, "...(truncated)") || !strings.Contains(desc, "run-42") {
		t.Fatalf("unexpected bug description: %s", desc[:200])
	}
	if truncateOneLine("a b c", 3) != "a b" || truncateOneLine("hello world today", 10) != "hello w..." {
		t.Fatal("unexpected truncateOneLine result")
	}
	if attachmentName("", "fallback.bin") != "fallback.bin" || attachmentName("/a/b/c.bin", "fallback.bin") != "c.bin" {
		t.Fatal("unexpected attachmentName result")
	}
}

func TestFuzzConcurrentRaceW31(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	store, err := NewLocalCorpusStore(filepath.Join(tmp, "corpus"))
	if err != nil {
		t.Fatal(err)
	}
	dry, err := NewYouTrackClient(YouTrackConfig{BaseURL: "https://youtrack.example.com", Project: "RA8EMU", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			localDir := filepath.Join(tmp, "w-"+strings.Repeat("a", id+1))
			_ = os.MkdirAll(localDir, 0o755)
			_ = os.WriteFile(filepath.Join(localDir, "seed.bin"), []byte(strings.Repeat("s", id+4)), 0o600)
			for j := 0; j < 15; j++ {
				_, _ = store.Push(context.Background(), "shared-target", localDir)
				_, _ = store.Pull(context.Background(), "shared-target", localDir)
				art, ok, err := ParseCrash("t", TargetEmulator, "bsikar/ra8-emulator", "", "", 1, "HardFault at main.zig:42\n#0 main.zig:42", "", "")
				if err != nil || !ok {
					t.Errorf("ParseCrash failed: ok=%v err=%v", ok, err)
					return
				}
				if _, err := dry.FileOrUpdateCrash(context.Background(), art); err != nil {
					t.Errorf("dry FileOrUpdateCrash failed: %v", err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

func FuzzFuzzTriageAndKeysW31(f *testing.F) {
	f.Add("HardFault at 0x02001000\n#0 src/main.zig:42", "usb/parser", "/tmp/a.bin", 12)
	f.Add("panic: overflow\n", "../bad/key", ".", 3)

	f.Fuzz(func(t *testing.T, logText, key, path string, maxLen int) {
		_ = classifyFaultLine(logText)
		_ = firstNonEmptyLine(logText)
		_, _, _ = ParseCrash("t", TargetFirmwareZig, "bsikar/ra8-firmware", "", "", 1, logText, "", "")
		if san, err := sanitizeCorpusKey(key); err == nil {
			if san == "" || strings.Contains(san, "/") || strings.Contains(san, "..") {
				t.Fatalf("unsafe sanitized corpus key: %q -> %q", key, san)
			}
		}
		_ = attachmentName(path, "default.bin")
		if maxLen >= 0 && maxLen <= 256 {
			_ = truncateOneLine(logText, maxLen)
		}
	})
}
