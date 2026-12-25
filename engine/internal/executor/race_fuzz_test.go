// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package executor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
)

type shortWriter struct {
	limit int
}

func (w shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit {
		return w.limit, nil
	}
	return len(p), nil
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func makeGitCheckout(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "clean.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("write clean.txt: %v", err)
	}
	return root
}

func TestExecutorGateStepConcurrencyAndBoundaries(t *testing.T) {
	root := makeGitCheckout(t)

	// RunGateStep: unknown gate rejected, valid gate succeeds concurrently under -race.
	if _, err := RunGateStep(context.Background(), root, "ra8ci:not-a-gate", nil, io.Discard, io.Discard); !errors.Is(err, ErrUnreviewedTask) {
		t.Fatalf("unknown gate err = %v, want ErrUnreviewedTask", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out, errBuf bytes.Buffer
			code, err := RunGateStep(context.Background(), root, "ra8ci:runner-clock", []string{"--selftest"}, &out, &errBuf)
			if err != nil {
				t.Errorf("RunGateStep concurrent err: %v", err)
			}
			_ = code
		}()
	}
	wg.Wait()

	// RunWithCatalog boundary checks: nil catalog, relative/missing .git root, unreviewed task, nil writers, cancel.
	if _, err := RunWithCatalog(context.Background(), root, nil, catalog.Task{}, nil, io.Discard, io.Discard); !errors.Is(err, catalog.ErrInvalidCatalog) {
		t.Fatalf("nil catalog err = %v, want ErrInvalidCatalog", err)
	}
	catDir := t.TempDir()
	catJSON := []byte(`{"schema_version":1,"tasks":[{"name":"runner-clock-check","version":1,"tier":"required","scope":"safe-local-read-only","os":["linux","windows"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":30,"board_policy":"none","steps":[{"name":"clock","program":"ra8ci:runner-clock","args":["--selftest"]}],"outputs":[],"retry":{"max_attempts":1},"resource_hints":{}}]}`)
	catPath := filepath.Join(catDir, "tasks.json")
	if err := os.WriteFile(catPath, catJSON, 0o600); err != nil {
		t.Fatalf("write tasks.json: %v", err)
	}
	canon, err := catalog.CanonicalJSON(catJSON)
	if err != nil {
		t.Fatalf("catalog.CanonicalJSON: %v", err)
	}
	catSum := sha256.Sum256(canon)
	t.Setenv("RA8_CI_CATALOG_FILE", catPath)
	t.Setenv("RA8_CI_CATALOG_SHA256", hex.EncodeToString(catSum[:]))
	defs, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	if reviewed, ok := defs.Task("runner-clock-check"); ok {
		var out, errBuf bytes.Buffer
		if res, err := RunWithCatalog(context.Background(), root, defs, reviewed, nil, &out, &errBuf); err != nil || res.ExitCode != 0 {
			t.Fatalf("RunWithCatalog valid gate task: res=%+v err=%v", res, err)
		}
	}
	if _, err := RunWithCatalog(context.Background(), "relative/path", defs, catalog.Task{Name: "x"}, nil, io.Discard, io.Discard); !errors.Is(err, catalog.ErrInvalidCheckout) {
		t.Fatalf("relative root err = %v, want ErrInvalidCheckout", err)
	}
	noGit := t.TempDir()
	if _, err := RunWithCatalog(context.Background(), noGit, defs, catalog.Task{Name: "x"}, nil, io.Discard, io.Discard); !errors.Is(err, catalog.ErrInvalidCheckout) {
		t.Fatalf("missing .git err = %v, want ErrInvalidCheckout", err)
	}
	if _, err := RunWithCatalog(context.Background(), root, defs, catalog.Task{Name: "unreviewed-task"}, nil, io.Discard, io.Discard); !errors.Is(err, ErrUnreviewedTask) {
		t.Fatalf("unreviewed task err = %v, want ErrUnreviewedTask", err)
	}

	// Run a real safe-local gate task via runBoundTask with cancelled ctx, nil writers, negative grace, and valid execution.
	gateTask, ok := defs.Task("runner-clock-check")
	if !ok {
		t.Fatal("missing runner-clock-check task from loaded catalog")
	}
	if _, err := runBoundTask(nil, root, gateTask, nil, func(string) (io.Writer, io.Writer) { return io.Discard, io.Discard }, time.Second, nil); err == nil {
		t.Fatal("runBoundTask(nil ctx) must fail")
	}
	if _, err := runBoundTask(context.Background(), root, gateTask, nil, nil, time.Second, nil); err == nil {
		t.Fatal("runBoundTask(nil writers) must fail")
	}
	if _, err := runBoundTask(context.Background(), root, gateTask, nil, func(string) (io.Writer, io.Writer) { return io.Discard, io.Discard }, -time.Second, nil); err == nil {
		t.Fatal("runBoundTask(negative grace) must fail")
	}
	if _, err := runBoundTask(context.Background(), root, gateTask, nil, func(string) (io.Writer, io.Writer) { return nil, io.Discard }, time.Second, nil); err == nil {
		t.Fatal("runBoundTask(nil step stdout) must fail")
	}

	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := runBoundTask(cancelledCtx, root, gateTask, nil, func(string) (io.Writer, io.Writer) { return io.Discard, io.Discard }, time.Second, nil)
	if err != nil || !res.Cancelled || res.ExitCode != noChildExit {
		t.Fatalf("cancelled runBoundTask: res=%+v err=%v", res, err)
	}

	// Failing log writer must propagate error out of runStep.
	failW := failingWriter{err: errors.New("sink broken")}
	if _, err := runBoundTask(context.Background(), root, gateTask, nil, func(string) (io.Writer, io.Writer) { return failW, failW }, time.Second, nil); err == nil {
		t.Fatal("failing log writer must return an error")
	}
}

func TestExecutorSanitizePathDigestWriterAndBetweenSteps(t *testing.T) {
	root := makeGitCheckout(t)
	if _, err := sanitizePathList(root, "relative/bin"); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("relative PATH err = %v, want ErrUnsafeEnvironment", err)
	}
	if _, err := sanitizePathList(root, root+string(os.PathListSeparator)+"/usr/bin"); !errors.Is(err, ErrUnsafeEnvironment) {
		t.Fatalf("checkout-in-PATH err = %v, want ErrUnsafeEnvironment", err)
	}
	cleaned, err := sanitizePathList(root, string(os.PathListSeparator)+"/usr/bin"+string(os.PathListSeparator))
	if err != nil || cleaned != "/usr/bin" {
		t.Fatalf("sanitizePathList empty segments = %q, err=%v", cleaned, err)
	}

	env, err := cleanEnvironment(root)
	if err != nil {
		t.Fatalf("cleanEnvironment: %v", err)
	}
	hasLocalToolchain := false
	for _, kv := range env {
		if kv == "GOTOOLCHAIN=local" {
			hasLocalToolchain = true
		}
	}
	if !hasLocalToolchain {
		t.Fatal("cleanEnvironment missing GOTOOLCHAIN=local")
	}

	// digestWriter short write and hash accuracy.
	dw := newDigestWriter(shortWriter{limit: 3})
	if n, err := dw.Write([]byte("abcdef")); n != 3 || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("shortWrite n=%d err=%v, want 3/ErrShortWrite", n, err)
	}
	gotHash, gotBytes := dw.digest()
	want := sha256.Sum256([]byte("abc"))
	if gotBytes != 3 || gotHash != hex.EncodeToString(want[:]) {
		t.Fatalf("digestWriter hash=%s bytes=%d", gotHash, gotBytes)
	}

	// endedBetweenSteps invariants.
	base := Result{TaskName: "t", ExitCode: 0}
	if got := endedBetweenSteps(base, nil); got.ExitCode != 0 || got.Cancelled || got.TimedOut {
		t.Fatalf("endedBetweenSteps(nil) mutated result: %+v", got)
	}
	if got := endedBetweenSteps(base, context.DeadlineExceeded); !got.TimedOut || got.Cancelled || got.ExitCode != noChildExit {
		t.Fatalf("endedBetweenSteps(DeadlineExceeded) = %+v", got)
	}
	if got := endedBetweenSteps(base, context.Canceled); got.TimedOut || !got.Cancelled || got.ExitCode != noChildExit {
		t.Fatalf("endedBetweenSteps(Canceled) = %+v", got)
	}
}

func FuzzExecutorSanitizePathAndDigestWriter(f *testing.F) {
	f.Add("/usr/bin:/bin", []byte("hello world"))
	f.Add(":/usr/local/bin:", []byte{})
	f.Add("relative/dir", []byte{0, 1, 2, 255})

	root := makeGitCheckout(&testing.T{})
	f.Fuzz(func(t *testing.T, pathList string, data []byte) {
		_, _ = sanitizePathList(root, pathList)
		var buf bytes.Buffer
		dw := newDigestWriter(&buf)
		n, err := dw.Write(data)
		if err != nil || n != len(data) {
			t.Fatalf("digestWriter Write(%d) = %d, %v", len(data), n, err)
		}
		gotHex, gotBytes := dw.digest()
		want := sha256.Sum256(data)
		if gotBytes != int64(len(data)) || gotHex != hex.EncodeToString(want[:]) {
			t.Fatalf("digest mismatch: got %s (%d), want %x (%d)", gotHex, gotBytes, want, len(data))
		}
	})
}
