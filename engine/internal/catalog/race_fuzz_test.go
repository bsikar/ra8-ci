// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestCatalogCanonicalJSONDiscoverAndArgBindingConcurrency(t *testing.T) {
	// CanonicalJSON determinism + duplicate key / trailing data rejection.
	rawA := []byte(`{"b":1,"a":[true,null,"hi"]}`)
	rawB := []byte(`{ "a" : [ true , null , "hi" ] , "b" : 1 }`)
	canonA, err := CanonicalJSON(rawA)
	if err != nil {
		t.Fatalf("CanonicalJSON A: %v", err)
	}
	canonB, err := CanonicalJSON(rawB)
	if err != nil {
		t.Fatalf("CanonicalJSON B: %v", err)
	}
	if string(canonA) != string(canonB) {
		t.Fatalf("CanonicalJSON not canonical: %s vs %s", canonA, canonB)
	}
	if _, err := CanonicalJSON([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("CanonicalJSON must reject duplicate keys")
	}
	if _, err := CanonicalJSON([]byte(`{"a":1}{}`)); err == nil {
		t.Fatal("CanonicalJSON must reject trailing JSON")
	}

	// Build a local catalog directory and run DiscoverLocal concurrently under -race.
	catDir := t.TempDir()
	tasksJSON := []byte(`{"schema_version":1,"tasks":[{"name":"runner-clock","version":1,"tier":"required","scope":"safe-local-read-only","os":["linux","windows"],"capabilities":[],"args_schema":{"positional":[],"flags":[]},"deadline_seconds":30,"board_policy":"none","steps":[{"name":"clock","program":"ra8ci:runner-clock","args":["--selftest"]}],"outputs":["artifacts/report.json","artifacts/*.txt"],"retry":{"max_attempts":1},"resource_hints":{}}]}`)
	canon, err := CanonicalJSON(tasksJSON)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	digest := hex.EncodeToString(sum[:])

	sub := filepath.Join(catDir, "catalog")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "tasks.json"), tasksJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "sha256.txt"), []byte(digest+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, cat, err := DiscoverLocal(catDir)
			if err != nil {
				t.Errorf("concurrent DiscoverLocal: %v", err)
				return
			}
			if cat.Digest() != digest {
				t.Errorf("digest mismatch: got %s want %s", cat.Digest(), digest)
			}
			task, ok := cat.Task("runner-clock")
			if !ok {
				t.Error("missing runner-clock task")
				return
			}
			if _, err := task.BindArguments(nil); err != nil {
				t.Errorf("BindArguments(nil): %v", err)
			}
			if _, err := task.BindArguments(map[string]string{"undeclared": "x"}); err == nil {
				t.Error("BindArguments with undeclared arg must fail")
			}
			if _, err := StepArgv(task.Steps[0], nil); err != nil {
				t.Errorf("StepArgv: %v", err)
			}
		}()
	}
	wg.Wait()

	// Output pattern & glob classification boundaries.
	if !ValidOutputPattern("artifacts/out.bin") || !ValidOutputPattern("artifacts/*.json") {
		t.Fatal("valid output patterns rejected")
	}
	if !IsOutputGlob("artifacts/*.json") || IsOutputGlob("artifacts/out.bin") {
		t.Fatal("IsOutputGlob classification mismatch")
	}
	for _, bad := range []string{"", "../escape.txt", "/abs/path.txt", "a/b\x00c.txt"} {
		if ValidOutputPattern(bad) {
			t.Fatalf("ValidOutputPattern must reject %q", bad)
		}
	}

	// Reviewed script & Zig build step allowlists.
	if len(ReviewedScriptPaths()) == 0 || IsReviewedScriptPath("../evil.sh") {
		t.Fatal("ReviewedScriptPaths boundary check failed")
	}
	if len(ReviewedZigBuildSteps()) == 0 || IsReviewedZigBuildStep("rm-rf") {
		t.Fatal("ReviewedZigBuildSteps boundary check failed")
	}
}

func FuzzCatalogCanonicalJSONAndPatterns(f *testing.F) {
	f.Add([]byte(`{"z":1,"a":2}`), "artifacts/*.json", "ek-ra8d2", "examples/hil/app")
	f.Add([]byte(`{"a":1,"a":2}`), "../escape", "bad\nmodel", "")
	f.Add([]byte(`[1,2,3]{}`), "", strings.Repeat("x", 300), strings.Repeat("p/", 100))

	f.Fuzz(func(t *testing.T, raw []byte, pattern, model, manifest string) {
		if len(raw) <= 8192 {
			canon, err := CanonicalJSON(raw)
			if err == nil {
				// Canonicalization must be idempotent.
				canon2, err2 := CanonicalJSON(canon)
				if err2 != nil || string(canon2) != string(canon) {
					t.Fatalf("CanonicalJSON not idempotent: %v", err2)
				}
			}
		}
		_ = ValidOutputPattern(pattern)
		_ = IsOutputGlob(pattern)
		_ = argumentTextReviewCanRead(pattern)
		_ = boardModelARecordCanHold(model)
		_ = manifestPathARecordCanHold(manifest)
	})
}
