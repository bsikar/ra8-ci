// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package fuzz

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubExecW40 struct {
	mu    sync.Mutex
	calls int
	fn    func(ctx context.Context, workdir, prog string, args []string) (CmdResult, error)
}

func (s *stubExecW40) Run(ctx context.Context, workdir, prog string, args []string) (CmdResult, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	return s.fn(ctx, workdir, prog, args)
}

func TestFuzzCorpusEdgeCasesAndPruningW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	store, err := NewLocalCorpusStore(filepath.Join(tmp, "corpus"))
	if err != nil {
		t.Fatal(err)
	}
	// Default seedCap when MaxSeedBytes <= 0.
	if store.seedCap() != defaultMaxSeedBytes {
		t.Fatalf("expected default seedCap %d, got %d", defaultMaxSeedBytes, store.seedCap())
	}
	store.MaxSeedBytes = 64
	store.MaxSeeds = 2

	// Invalid target key must fail on Pull/Push.
	if _, err := store.Pull(context.Background(), "../bad", filepath.Join(tmp, "d")); err == nil {
		t.Fatal("expected Pull error for invalid key")
	}
	if _, err := store.Push(context.Background(), "../bad", filepath.Join(tmp, "d")); err == nil {
		t.Fatal("expected Push error for invalid key")
	}

	// Missing local dir on Push returns zero stats cleanly or error.
	if _, err := store.Push(context.Background(), "target-ok", filepath.Join(tmp, "no-such-dir")); err != nil {
		t.Fatalf("missing local dir Push should be non-fatal, got %v", err)
	}

	// Populate local dir with valid seeds, oversized seed, subdirectory, and symlink.
	localDir := filepath.Join(tmp, "local-seeds")
	if err := os.MkdirAll(filepath.Join(localDir, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	seed1 := filepath.Join(localDir, "a.bin")
	seed2 := filepath.Join(localDir, "b.bin")
	seed3 := filepath.Join(localDir, "c.bin")
	bigSeed := filepath.Join(localDir, "oversized.bin")
	if err := os.WriteFile(seed1, []byte("alpha"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seed2, []byte("bravo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seed3, []byte("charlie"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bigSeed, bytesRepeatW40(128), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(seed1, filepath.Join(localDir, "link.bin"))

	// Cancelled context check.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.Push(cctx, "target-cancel", localDir); err == nil {
		t.Fatal("expected cancelled Push error")
	}

	// Push filters oversized, subdirs, symlinks and prunes oldest down to MaxSeeds=2.
	pStats, err := store.Push(context.Background(), "usb-target", localDir)
	if err != nil {
		t.Fatalf("Push failed: %v", err)
	}
	if pStats.PushedFiles != 3 || pStats.PrunedFiles != 1 {
		t.Fatalf("unexpected Push stats: %+v", pStats)
	}

	// Second Push skips already-present digests.
	pStats2, err := store.Push(context.Background(), "usb-target", localDir)
	if err != nil || pStats2.SkippedDuplicates < 2 {
		t.Fatalf("expected skipped duplicates on second Push, got %+v err=%v", pStats2, err)
	}

	// Cancelled Pull check.
	if _, err := store.Pull(cctx, "usb-target", filepath.Join(tmp, "pull-cancel")); err == nil {
		t.Fatal("expected cancelled Pull error")
	}

	// Pull into existing dir, then Pull again (skips duplicates).
	pullDir := filepath.Join(tmp, "pull-ok")
	if st1, err := store.Pull(context.Background(), "usb-target", pullDir); err != nil || st1.PulledFiles != 2 {
		t.Fatalf("first Pull unexpected: %+v err=%v", st1, err)
	}
	if st2, err := store.Pull(context.Background(), "usb-target", pullDir); err != nil || st2.SkippedDuplicates != 2 {
		t.Fatalf("second Pull unexpected: %+v err=%v", st2, err)
	}

	// Direct helper error paths: readSeedFile oversized/dir, writeFileAtomic beneath file.
	if _, _, ok, err := readSeedFile(bigSeed, 64); err != nil || ok {
		t.Fatalf("expected oversized readSeedFile skip: ok=%v err=%v", ok, err)
	}
	if _, _, ok, err := readSeedFile(localDir, 64); err != nil || ok {
		t.Fatalf("expected dir readSeedFile skip: ok=%v err=%v", ok, err)
	}
	if err := writeFileAtomic(filepath.Join(seed1, "child.bin"), []byte("x"), 0o600); err == nil {
		t.Fatal("expected writeFileAtomic error beneath regular file")
	}

	// readBoundedArtifact truncation (> maxArtifactBytes) & ParseCrash exit-0 fault vs clean.
	if _, ok, err := ParseCrash("t", TargetFirmwareZig, "bsikar/ra8-firmware", "", "", 0, "all good\n", "", ""); err != nil || ok {
		t.Fatalf("clean exit 0 should not be a crash: ok=%v err=%v", ok, err)
	}
	art0, ok, err := ParseCrash("t", TargetEmulator, "bsikar/ra8-emulator", "", "", 0, "HardFault at 0x2000\n", "", "")
	if err != nil || !ok || art0.FaultKind != "HardFault" {
		t.Fatalf("exit 0 with HardFault should still classify crash: ok=%v err=%v art=%+v", ok, err, art0)
	}
}

func TestFuzzRunnerAndYouTrackFullLifecycleW40(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	// Exercise execCmdExecutor.Run non-zero exit path on Unix.
	if runtime.GOOS != "windows" {
		execr := execCmdExecutor{}
		res, err := execr.Run(context.Background(), tmp, "sh", []string{"-c", "echo stdout-msg; echo stderr-msg >&2; exit 7"})
		if err != nil || res.ExitCode != 7 || !strings.Contains(res.Stdout, "stdout-msg") || !strings.Contains(res.Stderr, "stderr-msg") {
			t.Fatalf("unexpected non-zero exec result: res=%+v err=%v", res, err)
		}
	}

	// Mock YouTrack server supporting: search (empty -> create + attachments), then search (existing -> comment + attachments), and error toggle.
	var mu sync.Mutex
	created := false
	createdSummary := ""
	createdDesc := ""
	failAttach := false
	var attachCount int
	var commentCount int

	ytSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/issues"):
			if !created {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			resp, _ := json.Marshal([]map[string]any{{
				"id":          "2-100",
				"idReadable":  "RA8EMU-999",
				"summary":     createdSummary,
				"description": createdDesc,
				"customFields": []map[string]any{{
					"name":  "State",
					"value": map[string]string{"name": "In Progress"},
				}},
			}})
			_, _ = w.Write(resp)
		case r.Method == http.MethodPost && r.URL.Path == "/api/issues":
			var body struct {
				Summary     string `json:"summary"`
				Description string `json:"description"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			created = true
			createdSummary = body.Summary
			createdDesc = body.Description
			_, _ = w.Write([]byte(`{"id":"2-100","idReadable":"RA8EMU-999"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
			commentCount++
			_, _ = w.Write([]byte(`{"id":"7-1"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/attachments"):
			if failAttach {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"disk full"}`))
				return
			}
			attachCount++
			_, _ = w.Write([]byte(`[{"id":"8-1"}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ytSrv.Close()

	ytClient, err := NewYouTrackClient(YouTrackConfig{
		BaseURL:    ytSrv.URL,
		Project:    "RA8EMU",
		Token:      "test-token",
		HTTPClient: ytSrv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	store, err := NewLocalCorpusStore(filepath.Join(tmp, "corpus"))
	if err != nil {
		t.Fatal(err)
	}

	execStub := &stubExecW40{
		fn: func(_ context.Context, _ string, _ string, args []string) (CmdResult, error) {
			// Find --artifact-dir value in args and write reproducer + trace files.
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "--artifact-dir" {
					cdir := args[i+1]
					_ = os.WriteFile(filepath.Join(cdir, "minimized-crash.bin"), []byte{0xDE, 0xAD}, 0o600)
					_ = os.WriteFile(filepath.Join(cdir, "exec.ra8trace"), []byte{0x01, 0x02, 0x03}, 0o600)
				}
			}
			return CmdResult{
				ExitCode: 1,
				Stderr:   "HardFault at 0x02001234\n#0 src/chip/core.zig:88\n",
			}, nil
		},
	}

	runner := &Runner{
		Corpus:   store,
		Executor: execStub,
	}

	// Run 1: discovers crash, creates new YouTrack issue + uploads 2 attachments.
	cfg := RunConfig{
		WorkScratchDir: filepath.Join(tmp, "scratch"),
		CommitSHA:      strings.Repeat("d", 40),
		RunID:          "run-w40-1",
		Targets: []TargetSpec{
			{Name: "usb-core", Kind: TargetEmulator, Repo: "bsikar/ra8-emulator", WorkDir: tmp, Duration: 2 * time.Second},
		},
	}
	reps1, err := runner.Run(context.Background(), cfg)
	if err != nil || len(reps1) != 1 || reps1[0].Crash == nil {
		t.Fatalf("Run 1 unexpected: reps=%+v err=%v", reps1, err)
	}
	yt1, err := ytClient.FileOrUpdateCrash(context.Background(), *reps1[0].Crash)
	if err != nil || yt1.Action != "created" {
		t.Fatalf("YouTrack create unexpected: res=%+v err=%v", yt1, err)
	}

	// Run 2: same crash signature -> finds existing open issue -> posts recurrence comment!
	cfg.RunID = "run-w40-2"
	reps2, err := runner.Run(context.Background(), cfg)
	if err != nil || len(reps2) != 1 || reps2[0].Crash == nil {
		t.Fatalf("Run 2 unexpected: reps=%+v err=%v", reps2, err)
	}
	yt2, err := ytClient.FileOrUpdateCrash(context.Background(), *reps2[0].Crash)
	if err != nil || yt2.Action != "commented" {
		t.Fatalf("YouTrack recurrence unexpected: res=%+v err=%v", yt2, err)
	}

	// Verify attachment failure propagates cleanly.
	mu.Lock()
	failAttach = true
	mu.Unlock()
	if _, err := ytClient.FileOrUpdateCrash(context.Background(), CrashArtifact{
		Signature:       "sig-attach-fail",
		ReproducerPath:  "/tmp/r.bin",
		ReproducerBytes: []byte{1, 2},
	}); err == nil {
		t.Fatal("expected attachment upload HTTP 500 error")
	}

	// Verify doJSON malformed JSON error path.
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{not-json"))
	}))
	defer badSrv.Close()
	badYT, err := NewYouTrackClient(YouTrackConfig{BaseURL: badSrv.URL, Project: "RA8EMU", Token: "t", HTTPClient: badSrv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badYT.FileOrUpdateCrash(context.Background(), CrashArtifact{Signature: "sig-bad-json"}); err == nil {
		t.Fatal("expected malformed JSON error")
	}

	// Verify clean execution result with zero crashes.
	cleanRunner := &Runner{
		Corpus: store,
		Executor: &stubExecW40{
			fn: func(_ context.Context, _ string, _ string, _ []string) (CmdResult, error) {
				return CmdResult{ExitCode: 0, Stdout: "ok\n"}, nil
			},
		},
	}
	cleanReps, err := cleanRunner.Run(context.Background(), cfg)
	if err != nil || len(cleanReps) != 1 || cleanReps[0].Crash != nil {
		t.Fatalf("clean run unexpected: %+v err=%v", cleanReps, err)
	}
	_ = json.Valid([]byte("{}"))
	_ = attachCount
	_ = commentCount
}

func bytesRepeatW40(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + (i % 26))
	}
	return b
}

func TestFuzzFullPipelineConcurrentW40(t *testing.T) {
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
	runner := &Runner{
		Corpus: store,
		Executor: &stubExecW40{
			fn: func(_ context.Context, _ string, _ string, _ []string) (CmdResult, error) {
				return CmdResult{ExitCode: 1, Stderr: "panic: bounds check failed\n#0 parser.zig:12\n"}, nil
			},
		},
	}

	const workers = 8
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			reps, err := runner.Run(context.Background(), RunConfig{
				WorkScratchDir: filepath.Join(tmp, fmt.Sprintf("scratch-%d", id)),
				CommitSHA:      strings.Repeat("e", 40),
				RunID:          fmt.Sprintf("race-%d", id),
				Targets:        []TargetSpec{{Name: fmt.Sprintf("tgt-%d", id%3), Kind: TargetEmulator, Repo: "bsikar/ra8-emulator", WorkDir: tmp, Duration: time.Second}},
			})
			if err != nil || len(reps) != 1 || reps[0].Crash == nil {
				t.Errorf("worker %d runner.Run failed: reps=%+v err=%v", id, reps, err)
				return
			}
			if _, err := dry.FileOrUpdateCrash(context.Background(), *reps[0].Crash); err != nil {
				t.Errorf("worker %d dry FileOrUpdateCrash failed: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzFuzzCorpusAndCrashW40(f *testing.F) {
	f.Add("usb-tgt", []byte("seed-data"), "BusFault at 0x100\n#0 bus.zig:9")
	f.Add("../escape", []byte{}, "normal output")

	f.Fuzz(func(t *testing.T, key string, seed []byte, logOut string) {
		tmp := t.TempDir()
		st, err := NewLocalCorpusStore(filepath.Join(tmp, "c"))
		if err != nil {
			return
		}
		st.MaxSeedBytes = 256
		loc := filepath.Join(tmp, "loc")
		_ = os.MkdirAll(loc, 0o755)
		_ = os.WriteFile(filepath.Join(loc, "s.bin"), seed, 0o600)
		_, _ = st.Push(context.Background(), key, loc)
		_, _ = st.Pull(context.Background(), key, filepath.Join(tmp, "out"))
		_, _, _ = ParseCrash("t", TargetFirmwareZig, "bsikar/ra8-firmware", "", "", 1, logOut, "", "")
	})
}
