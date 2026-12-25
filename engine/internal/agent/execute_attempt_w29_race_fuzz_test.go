// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/source"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func w29InitAgentCheckoutAndCatalog(t *testing.T) (root, commitSHA, snapSHA string, defs *catalog.Catalog, task catalog.Task) {
	t.Helper()
	root = t.TempDir()
	runGit := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=tester@example.test",
			"GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=tester@example.test",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-q")
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello world\n"), 0o600); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	runGit("add", "hello.txt")
	runGit("commit", "-q", "-m", "initial commit")
	commitSHA = runGit("rev-parse", "HEAD")

	snap, err := source.Snapshot(context.Background(), root)
	if err != nil {
		t.Fatalf("source.Snapshot: %v", err)
	}
	snapSHA = snap.Digest

	catJSON := []byte(`{"schema_version":1,"tasks":[{"name":"runner-clock-w29","version":1,"tier":"required","scope":"safe-local-read-only","os":["linux","windows"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":30,"board_policy":"none","steps":[{"name":"clock","program":"ra8ci:runner-clock","args":["--selftest"]}],"outputs":["hello.txt"],"retry":{"max_attempts":1},"resource_hints":{}}]}`)
	canon, err := catalog.CanonicalJSON(catJSON)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	sum := sha256.Sum256(canon)
	digest := hex.EncodeToString(sum[:])

	catPath := filepath.Join(t.TempDir(), "tasks.json")
	if err := os.WriteFile(catPath, catJSON, 0o600); err != nil {
		t.Fatalf("write tasks.json: %v", err)
	}
	t.Setenv("RA8_CI_CATALOG_FILE", catPath)
	t.Setenv("RA8_CI_CATALOG_SHA256", digest)
	defs, err = catalog.Parse(catJSON, digest)
	if err != nil {
		t.Fatalf("catalog.Parse: %v", err)
	}
	var ok bool
	task, ok = defs.Task("runner-clock-w29")
	if !ok {
		t.Fatal("missing runner-clock-w29")
	}
	return root, commitSHA, snapSHA, defs, task
}

func TestAgentExecuteRunAndReportAndRunReservationW29(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("catalog OS allowlist requires linux or windows")
	}
	root, commitSHA, snapSHA, defs, task := w29InitAgentCheckoutAndCatalog(t)
	ctx := context.Background()

	assignID, _ := store.NewID()
	attemptID, _ := store.NewID()
	resID, _ := store.NewID()

	var claimReservationID atomic.Value
	claimReservationID.Store("")
	var returnNoContent atomic.Bool
	var cancelOnHeartbeat atomic.Bool
	var ackCount, logCount, artChunkCount, artManifestCount, resultCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/agents/me/claim":
			if returnNoContent.Load() {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			now := time.Now().UTC()
			grant := protocol.Assignment{
				SchemaVersion:     protocol.Version,
				AssignmentID:      assignID,
				AttemptID:         attemptID,
				AssignmentVersion: 1,
				FencingToken:      1,
				ReservationID:     claimReservationID.Load().(string),
				CatalogSHA256:     defs.Digest(),
				Task:              protocol.TaskRef{Name: task.Name, Version: task.Version},
				Source: protocol.SourceRef{
					Algorithm:      source.Algorithm,
					Commit:         commitSHA,
					SnapshotSHA256: snapSHA,
				},
				DeadlineAt:  now.Add(25 * time.Second),
				RemainingMS: 25000,
			}
			_ = json.NewEncoder(w).Encode(grant)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ack"):
			ackCount.Add(1)
			_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{SchemaVersion: protocol.Version, AssignmentVersion: 1, FencingToken: 1, Accepted: true})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/heartbeat"):
			_ = json.NewEncoder(w).Encode(protocol.HeartbeatResponse{
				SchemaVersion:     protocol.Version,
				AssignmentVersion: 1,
				FencingToken:      1,
				Cancel:            cancelOnHeartbeat.Load(),
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/logs"):
			logCount.Add(1)
			_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{SchemaVersion: protocol.Version, AssignmentVersion: 1, FencingToken: 1, Accepted: true})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/artifacts/chunk"):
			artChunkCount.Add(1)
			_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{SchemaVersion: protocol.Version, AssignmentVersion: 1, FencingToken: 1, Accepted: true})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/artifacts/manifest"):
			artManifestCount.Add(1)
			_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{SchemaVersion: protocol.Version, AssignmentVersion: 1, FencingToken: 1, Accepted: true})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/result"):
			resultCount.Add(1)
			_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{SchemaVersion: protocol.Version, AssignmentVersion: 1, FencingToken: 1, Accepted: true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ag := &Agent{
		base:    srv.URL,
		client:  srv.Client(),
		root:    root,
		catalog: defs,
	}

	// 1. RunOnce happy path -> exercises execute -> executeAttempt -> runAndReportAttempt ->
	//    executor.Run -> collectAttemptArtifacts -> artifactUploader -> terminalReceipt -> /result!
	worked, err := ag.RunOnce(ctx)
	if err != nil || !worked {
		t.Fatalf("RunOnce happy path = (%v, %v)", worked, err)
	}
	if ackCount.Load() < 1 || artChunkCount.Load() < 1 || artManifestCount.Load() < 1 || resultCount.Load() < 1 {
		t.Fatalf("expected full protocol flow: ack=%d chunk=%d manifest=%d result=%d",
			ackCount.Load(), artChunkCount.Load(), artManifestCount.Load(), resultCount.Load())
	}

	// 2. Unbound RunOnce rejects a claim carrying a non-empty ReservationID.
	claimReservationID.Store(resID)
	if worked, err := ag.RunOnce(ctx); !worked || !errors.Is(err, errUnsafeAssignment) {
		t.Fatalf("unbound RunOnce with reservation grant = (%v, %v)", worked, err)
	}

	// 3. RunReservation happy path + invalid args + 204 No Content + mismatched ReservationID.
	if _, err := (*Agent)(nil).RunReservation(ctx, resID); err == nil {
		t.Fatal("nil agent RunReservation must fail")
	}
	if _, err := ag.RunReservation(ctx, "not-a-uuid"); !errors.Is(err, protocol.ErrInvalid) {
		t.Fatalf("invalid reservationID = %v", err)
	}
	outcome, err := ag.RunReservation(ctx, resID)
	if err != nil || !outcome.ReceiptAccepted || outcome.ExitCode != 0 || outcome.ReservationID != resID {
		t.Fatalf("RunReservation happy path = (%+v, %v)", outcome, err)
	}
	otherResID, _ := store.NewID()
	if _, err := ag.RunReservation(ctx, otherResID); !errors.Is(err, errUnsafeAssignment) {
		t.Fatalf("mismatched ReservationID = %v, want errUnsafeAssignment", err)
	}
	returnNoContent.Store(true)
	if _, err := ag.RunReservation(ctx, resID); !errors.Is(err, errNoReservationAssignment) {
		t.Fatalf("204 RunReservation = %v, want errNoReservationAssignment", err)
	}
	returnNoContent.Store(false)

	// 4. executeAttempt guardrails: unknown task, wrong digest, bad snapshot SHA.
	badGrant := protocol.Assignment{
		SchemaVersion: protocol.Version, AssignmentID: assignID, AttemptID: attemptID,
		AssignmentVersion: 1, FencingToken: 1, CatalogSHA256: strings.Repeat("0", 64),
		Task: protocol.TaskRef{Name: task.Name, Version: task.Version},
		Source: protocol.SourceRef{
			Algorithm: source.Algorithm, Commit: commitSHA, SnapshotSHA256: snapSHA,
		},
		DeadlineAt: time.Now().UTC().Add(20 * time.Second), RemainingMS: 20000,
	}
	if _, accepted, err := ag.executeAttempt(ctx, badGrant); accepted || !errors.Is(err, errUnsafeAssignment) {
		t.Fatalf("digest mismatch executeAttempt = (%v, %v)", accepted, err)
	}
	badGrant.CatalogSHA256 = defs.Digest()
	badGrant.Source.SnapshotSHA256 = strings.Repeat("f", 64)
	if _, accepted, err := ag.executeAttempt(ctx, badGrant); accepted || !errors.Is(err, errUnsafeAssignment) {
		t.Fatalf("snapshot mismatch executeAttempt = (%v, %v)", accepted, err)
	}

	// 5. spentWithTheBudget & endedTheAttempt edge cases.
	if !endedTheAttempt(executor.Result{Cancelled: true}, context.Canceled) ||
		endedTheAttempt(executor.Result{Cancelled: false}, context.Canceled) ||
		endedTheAttempt(executor.Result{Cancelled: true}, errors.New("other")) {
		t.Fatal("endedTheAttempt mismatch")
	}
	if _, err := newArtifactCollector("", protocol.Assignment{}, nil, nil); err == nil {
		t.Fatal("empty root newArtifactCollector must fail")
	}

	// 6. 4-goroutine -race stress on RunReservation.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			out, err := ag.RunReservation(ctx, resID)
			if err != nil || !out.ReceiptAccepted {
				t.Errorf("worker %d RunReservation = (%+v, %v)", id, out, err)
			}
		}(i)
	}
	wg.Wait()
}

func FuzzAgentBudgetReceiptAndArtifactsW29(f *testing.F) {
	f.Add(30, 10, 0, true, false)
	f.Add(1, -5, 1, false, true)
	f.Add(0, 60, 2, false, false)

	f.Fuzz(func(t *testing.T, taskDeadlineSec, offsetSec, exitCode int, timedOut, cancelled bool) {
		if taskDeadlineSec < -100 || taskDeadlineSec > 100000 || offsetSec < -1000 || offsetSec > 100000 {
			return
		}
		now := time.Now().UTC()
		grant := protocol.Assignment{
			DeadlineAt: now.Add(time.Duration(offsetSec) * time.Second),
		}
		_, _ = assignmentBudget(grant, taskDeadlineSec)
		res := executor.Result{
			ExitCode:  exitCode,
			TimedOut:  timedOut,
			Cancelled: cancelled,
		}
		_ = endedTheAttempt(res, context.Canceled)
		_ = endedTheAttempt(res, errors.New("boom"))
	})
}
