// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package fuzz

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLocalCorpusStorePullPushDedupAndPrune(t *testing.T) {
	remoteRoot := t.TempDir()
	store, err := NewLocalCorpusStore(remoteRoot)
	if err != nil {
		t.Fatalf("NewLocalCorpusStore: %v", err)
	}
	store.MaxSeedBytes = 1024
	store.MaxSeeds = 2

	localA := t.TempDir()
	if err := os.WriteFile(filepath.Join(localA, "seed1"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localA, "seed1_dup"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localA, "empty"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localA, "too_big"), make([]byte, 2048), 0o644); err != nil {
		t.Fatal(err)
	}

	pushStats, err := store.Push(context.Background(), "bsikar/ra8-emulator/ra8_emulator", localA)
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if pushStats.PushedFiles != 1 || pushStats.SkippedDuplicates != 1 {
		t.Fatalf("unexpected push stats: %+v", pushStats)
	}

	localB := t.TempDir()
	pullStats, err := store.Pull(context.Background(), "bsikar/ra8-emulator/ra8_emulator", localB)
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if pullStats.PulledFiles != 1 || pullStats.PulledBytes != 5 {
		t.Fatalf("unexpected pull stats: %+v", pullStats)
	}

	// Pulling again should skip existing digest.
	pullAgain, err := store.Pull(context.Background(), "bsikar/ra8-emulator/ra8_emulator", localB)
	if err != nil {
		t.Fatalf("Pull again: %v", err)
	}
	if pullAgain.PulledFiles != 0 || pullAgain.SkippedDuplicates != 1 {
		t.Fatalf("unexpected repeat pull stats: %+v", pullAgain)
	}

	// Add two more distinct seeds so MaxSeeds=2 prunes one.
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(localB, "seed2"), []byte("beta"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(localB, "seed3"), []byte("gamma"), 0o644); err != nil {
		t.Fatal(err)
	}
	push2, err := store.Push(context.Background(), "bsikar/ra8-emulator/ra8_emulator", localB)
	if err != nil {
		t.Fatalf("Push 2: %v", err)
	}
	if push2.PushedFiles != 2 || push2.PrunedFiles != 1 {
		t.Fatalf("expected 2 pushed and 1 pruned, got %+v", push2)
	}
}

type fakeExecutor struct {
	calls []struct {
		dir     string
		program string
		args    []string
	}
	runFn func(dir, program string, args []string) (CmdResult, error)
}

func (f *fakeExecutor) Run(_ context.Context, dir, program string, args []string) (CmdResult, error) {
	f.calls = append(f.calls, struct {
		dir     string
		program string
		args    []string
	}{dir: dir, program: program, args: append([]string(nil), args...)})
	return f.runFn(dir, program, args)
}

type fakeMinimizer struct {
	called bool
}

func (m *fakeMinimizer) Minimize(_ context.Context, _ TargetSpec, reproducerPath, artifactDir string) (string, string, error) {
	m.called = true
	minPath := filepath.Join(artifactDir, "minimized-repro.bin")
	if err := os.WriteFile(minPath, []byte("MIN"), 0o644); err != nil {
		return "", "", err
	}
	tracePath := filepath.Join(artifactDir, "crash.ra8trace")
	if err := os.WriteFile(tracePath, []byte("TRACEV1\x00"), 0o644); err != nil {
		return "", "", err
	}
	_ = reproducerPath
	return minPath, tracePath, nil
}

func TestRunnerOrchestratesZigAndEmulatorFuzzWithCorpusSyncAndTriage(t *testing.T) {
	corpusRoot := t.TempDir()
	store, err := NewLocalCorpusStore(corpusRoot)
	if err != nil {
		t.Fatal(err)
	}
	seedInitDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(seedInitDir, "init.bin"), []byte("seed0"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Push(context.Background(), "bsikar/ra8-emulator/emu-fuzz", seedInitDir); err != nil {
		t.Fatal(err)
	}

	exec := &fakeExecutor{
		runFn: func(_ string, program string, args []string) (CmdResult, error) {
			if program == "zig" {
				// Simulate clean Zig fuzz run.
				return CmdResult{ExitCode: 0, Stdout: "All 12 fuzz tests passed.\n"}, nil
			}
			// Simulate emulator discovering a new corpus seed and a crash artifact.
			var corpusDir, artifactDir string
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--corpus" {
					corpusDir = args[i+1]
				}
				if args[i] == "--artifact-dir" {
					artifactDir = args[i+1]
				}
			}
			if err := os.WriteFile(filepath.Join(corpusDir, "new-edge.seed"), []byte("new-seed"), 0o644); err != nil {
				return CmdResult{}, err
			}
			if err := os.WriteFile(filepath.Join(artifactDir, "crash-001.input"), []byte("RAWCRASHBYTES"), 0o644); err != nil {
				return CmdResult{}, err
			}
			return CmdResult{
				ExitCode: 1,
				Stderr: "2026-12-16T03:00:00Z HardFault at PC=0x20001234 pid=42\n" +
					"#0 0x08001000 in peripheral_mmio_write src/periph.zig:144\n" +
					"#1 0x08002000 in cpu_step src/cpu.zig:89\n",
			}, nil
		},
	}
	min := &fakeMinimizer{}
	runner := &Runner{Corpus: store, Executor: exec, Minimizer: min}

	scratch := t.TempDir()
	reports, err := runner.Run(context.Background(), RunConfig{
		WorkScratchDir: scratch,
		CommitSHA:      "deadbeef1234",
		RunID:          "nightly-20261216",
		Targets: []TargetSpec{
			{
				Name:     "fw-fuzz",
				Kind:     TargetFirmwareZig,
				Repo:     "bsikar/ra8-firmware",
				WorkDir:  "/tmp/fw",
				Duration: 30 * time.Minute,
			},
			{
				Name:       "emu-fuzz",
				Kind:       TargetEmulator,
				Repo:       "bsikar/ra8-emulator",
				WorkDir:    "/tmp/emu",
				BinaryPath: "/usr/local/bin/ra8_emulator",
				Duration:   45 * time.Minute,
			},
		},
	})
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}
	if len(reports) != 2 {
		t.Fatalf("len(reports) = %d, want 2", len(reports))
	}
	if reports[0].Program != "zig" || reports[0].Args[0] != "build" || reports[0].Args[1] != "test" || reports[0].Args[2] != "--fuzz" {
		t.Fatalf("unexpected zig argv: %s %v", reports[0].Program, reports[0].Args)
	}
	if reports[0].Crash != nil {
		t.Fatalf("expected no crash on clean zig run, got %+v", reports[0].Crash)
	}

	emuRep := reports[1]
	if emuRep.PullStats.PulledFiles != 1 {
		t.Fatalf("expected 1 pulled seed for emu-fuzz, got %+v", emuRep.PullStats)
	}
	if emuRep.PushStats.PushedFiles != 1 {
		t.Fatalf("expected 1 new pushed seed despite crash, got %+v", emuRep.PushStats)
	}
	if !min.called || emuRep.Crash == nil {
		t.Fatalf("expected minimizer and crash artifact, got min=%v crash=%+v", min.called, emuRep.Crash)
	}
	if emuRep.Crash.FaultKind != "HardFault" {
		t.Fatalf("FaultKind = %q, want HardFault", emuRep.Crash.FaultKind)
	}
	if string(emuRep.Crash.ReproducerBytes) != "MIN" || string(emuRep.Crash.TraceBytes) != "TRACEV1\x00" {
		t.Fatalf("unexpected crash attachments: repro=%q trace=%q", emuRep.Crash.ReproducerBytes, emuRep.Crash.TraceBytes)
	}
}

func TestCrashSignatureDeduplicatesVolatileAddressesAndTimestamps(t *testing.T) {
	logA := "2026-12-16T01:02:03Z thread 12 panic: MemManage fault at 0x2000abcd pid=101\n#0 0x08001111 in foo /tmp/run-1/src/main.zig:55\n"
	logB := "2026-12-17T04:05:06Z thread 99 panic: MemManage fault at 0x2000ffff pid=888\n#0 0x08009999 in foo /tmp/run-2/src/main.zig:55\n"
	logC := "2026-12-17T04:05:06Z thread 99 panic: UsageFault divide by zero\n#0 0x08009999 in bar /tmp/run-2/src/math.zig:12\n"

	a, ok, err := ParseCrash("emu", TargetEmulator, "bsikar/ra8-emulator", "aaa", "r1", 1, logA, "", "")
	if err != nil || !ok {
		t.Fatalf("ParseCrash A failed: ok=%v err=%v", ok, err)
	}
	b, ok, err := ParseCrash("emu", TargetEmulator, "bsikar/ra8-emulator", "bbb", "r2", 1, logB, "", "")
	if err != nil || !ok {
		t.Fatalf("ParseCrash B failed: ok=%v err=%v", ok, err)
	}
	c, ok, err := ParseCrash("emu", TargetEmulator, "bsikar/ra8-emulator", "ccc", "r3", 1, logC, "", "")
	if err != nil || !ok {
		t.Fatalf("ParseCrash C failed: ok=%v err=%v", ok, err)
	}
	if a.Signature != b.Signature {
		t.Fatalf("expected identical signatures for normalized crashes, got %s vs %s", a.Signature, b.Signature)
	}
	if a.Signature == c.Signature {
		t.Fatalf("expected distinct signatures for distinct crashes, both %s", a.Signature)
	}
}

func TestYouTrackClientFilesAndDeduplicatesCrashIssues(t *testing.T) {
	type recordedReq struct {
		method string
		path   string
		body   string
	}
	var requests []recordedReq
	var openIssues []ytSearchIssue
	var attachedNames []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/attachments") && r.Method == http.MethodPost {
			mr, err := r.MultipartReader()
			if err != nil {
				t.Fatalf("MultipartReader: %v", err)
			}
			for {
				part, err := mr.NextPart()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("NextPart: %v", err)
				}
				_, _ = io.ReadAll(part)
				attachedNames = append(attachedNames, part.FileName())
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"id":"att-1"}]`))
			return
		}
		raw, _ := io.ReadAll(r.Body)
		requests = append(requests, recordedReq{method: r.Method, path: r.URL.Path, body: string(raw)})

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/issues":
			_ = json.NewEncoder(w).Encode(openIssues)
		case r.Method == http.MethodPost && r.URL.Path == "/api/issues":
			var body struct {
				Summary     string `json:"summary"`
				Description string `json:"description"`
			}
			_ = json.Unmarshal(raw, &body)
			openIssues = append(openIssues, ytSearchIssue{
				ID:          "2-999",
				IDReadable:  "RA8EMU-999",
				Summary:     body.Summary,
				Description: body.Description,
				CustomFields: []ytCustomField{{
					Name:  "State",
					Value: json.RawMessage(`{"name":"To Do"}`),
				}},
			})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"2-999","idReadable":"RA8EMU-999"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"c-1"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewYouTrackClient(YouTrackConfig{
		BaseURL:    srv.URL,
		Token:      "secret-tok",
		Project:    "RA8EMU",
		Assignee:   "bsikar",
		SprintName: "Sprint 3",
	})
	if err != nil {
		t.Fatalf("NewYouTrackClient: %v", err)
	}

	crash := CrashArtifact{
		TargetName:      "ra8_emulator",
		TargetKind:      TargetEmulator,
		Repo:            "bsikar/ra8-emulator",
		CommitSHA:       "11112222",
		RunID:           "run-1",
		FaultKind:       "HardFault",
		SummaryLine:     "HardFault on unaligned DMA",
		Signature:       "ra8fuzz-0123456789abcdef",
		RawLog:          "HardFault...",
		ReproducerPath:  "/tmp/minimized.bin",
		ReproducerBytes: []byte{1, 2, 3},
		TracePath:       "/tmp/fault.ra8trace",
		TraceBytes:      []byte("RA8T"),
	}

	// First run: creates new issue + attaches both files.
	res1, err := client.FileOrUpdateCrash(context.Background(), crash)
	if err != nil {
		t.Fatalf("FileOrUpdateCrash 1: %v", err)
	}
	if res1.Action != "created" || res1.IssueID != "RA8EMU-999" || len(res1.Attachments) != 2 {
		t.Fatalf("unexpected result 1: %+v", res1)
	}
	if len(attachedNames) != 2 || attachedNames[0] != "minimized.bin" || attachedNames[1] != "fault.ra8trace" {
		t.Fatalf("unexpected attached names: %v", attachedNames)
	}

	// Second run with same signature: posts comment instead of creating duplicate.
	crash.CommitSHA = "33334444"
	crash.RunID = "run-2"
	res2, err := client.FileOrUpdateCrash(context.Background(), crash)
	if err != nil {
		t.Fatalf("FileOrUpdateCrash 2: %v", err)
	}
	if res2.Action != "commented" || res2.IssueID != "RA8EMU-999" {
		t.Fatalf("expected recurrence comment on RA8EMU-999, got %+v", res2)
	}

	// Closed existing issue should not suppress creating a new regression issue.
	openIssues[0].CustomFields[0].Value = json.RawMessage(`{"name":"Completed"}`)
	res3, err := client.FileOrUpdateCrash(context.Background(), crash)
	if err != nil {
		t.Fatalf("FileOrUpdateCrash 3: %v", err)
	}
	if res3.Action != "created" {
		t.Fatalf("expected new issue when previous issue is Completed, got %+v", res3)
	}
}
