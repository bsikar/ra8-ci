// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/source"
)

const (
	testAssignID  = "0195b3c4-d5e6-7000-8000-000000000001"
	testAttemptID = "0195b3c4-d5e6-7000-9000-000000000002"
	testResID     = "0195b3c4-d5e6-7000-a000-000000000003"
	testCommit    = "0123456789abcdef0123456789abcdef01234567"
	testSHA       = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func sampleHostFacts(osName string, at time.Time) HostFacts {
	lk := "linux_load1"
	if osName == "windows" {
		lk = "cpu_busy_equivalent"
	}
	return HostFacts{
		Cores:        4,
		RAMBytes:     8 << 30,
		RAMFreeBytes: 4 << 30,
		Load1:        0.5,
		LoadKind:     lk,
		OS:           osName,
		Arch:         "amd64",
		CapturedAt:   at,
	}
}

func sampleAssignment(now time.Time) Assignment {
	return Assignment{
		SchemaVersion:     Version,
		AssignmentID:      testAssignID,
		AttemptID:         testAttemptID,
		AssignmentVersion: 1,
		FencingToken:      7,
		ReservationID:     testResID,
		Task:              TaskRef{Name: "emu-unit-tests", Version: 1},
		CatalogSHA256:     testSHA,
		Source: SourceRef{
			Algorithm:      source.Algorithm,
			Commit:         testCommit,
			SnapshotSHA256: testSHA,
		},
		DeadlineAt:  now.Add(10 * time.Minute),
		RemainingMS: 600_000,
	}
}

func sampleReceipt(now time.Time) TerminalReceipt {
	exit0 := 0
	emptySHA := sha256Hex(nil)
	outSHA := sha256Hex([]byte("ok\n"))
	return TerminalReceipt{
		SchemaVersion:        Version,
		AssignmentID:         testAssignID,
		AttemptID:            testAttemptID,
		AssignmentVersion:    1,
		FencingToken:         7,
		Outcome:              "succeeded",
		ChildExitCode:        &exit0,
		EvidenceComplete:     true,
		StartedAt:            now,
		EndedAt:              now.Add(5 * time.Second),
		DurationNS:           int64(5 * time.Second),
		FinalLogSequence:     1,
		CatalogSHA256:        testSHA,
		SourceSnapshotSHA256: testSHA,
		HostFactsAtStart:     sampleHostFacts("linux", now),
		HostFactsAtEnd:       sampleHostFacts("linux", now.Add(5*time.Second)),
		Steps: []StepSummary{
			{
				Name:         "build",
				StartedAt:    now,
				EndedAt:      now.Add(5 * time.Second),
				DurationNS:   int64(5 * time.Second),
				ExitCode:     0,
				StdoutSHA256: outSHA,
				StderrSHA256: emptySHA,
				StdoutBytes:  3,
				StderrBytes:  0,
			},
		},
	}
}

func TestDecodeStrictAndCoreMessages(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

	// DecodeStrict checks.
	var dst struct {
		Name string `json:"name"`
	}
	if err := DecodeStrict(strings.NewReader(`{"name":"ok"}`), &dst); err != nil || dst.Name != "ok" {
		t.Fatalf("DecodeStrict valid failed: %v %+v", err, dst)
	}
	if err := DecodeStrict(nil, &dst); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil reader must fail")
	}
	if err := DecodeStrict(strings.NewReader(`{}`), nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil target must fail")
	}
	if err := DecodeStrict(strings.NewReader(`{"name":"ok","extra":1}`), &dst); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown field must fail")
	}
	if err := DecodeStrict(strings.NewReader(`{"name":"ok"}{"name":"two"}`), &dst); !errors.Is(err, ErrInvalid) {
		t.Fatalf("trailing json must fail")
	}
	if err := DecodeStrict(bytes.NewReader(bytes.Repeat([]byte(" "), MaxJSONBytes+1)), &dst); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized json must fail")
	}

	// IDs, commits, hashes.
	if !ValidID(testAssignID) || ValidID("0195b3c4-d5e6-4000-8000-000000000001") || ValidID(strings.ToUpper(testAssignID)) {
		t.Fatalf("ValidID mismatch")
	}
	if !ValidCommit(testCommit) || !ValidCommit(testSHA) || ValidCommit("deadbeef") || ValidCommit(strings.ToUpper(testCommit)) {
		t.Fatalf("ValidCommit mismatch")
	}

	// Assignment, Claim, Ack, Heartbeat, Responses, LogChunk.
	assign := sampleAssignment(now)
	if err := assign.Validate(); err != nil {
		t.Fatalf("valid assignment failed: %v", err)
	}
	badAssign := assign
	badAssign.Task.Name = "BAD TASK!"
	if err := badAssign.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad task name must fail")
	}

	claim := ClaimRequest{SchemaVersion: Version, HostFacts: sampleHostFacts("linux", now), PollWaitMS: 1000, ReservationID: testResID, IsolatedWorktree: true}
	if err := claim.Validate(); err != nil {
		t.Fatalf("valid claim failed: %v", err)
	}
	badClaim := claim
	badClaim.HostFacts = sampleHostFacts("windows", now)
	if err := badClaim.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("isolated worktree on windows must fail")
	}

	badFacts := sampleHostFacts("linux", now)
	badFacts.Load1 = math.NaN()
	if err := badFacts.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NaN load must fail")
	}
	badFacts = sampleHostFacts("linux", now)
	badFacts.Arch = "bad arch!"
	if err := badFacts.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad arch must fail")
	}

	ack := Ack{
		SchemaVersion: Version, AssignmentID: testAssignID, AttemptID: testAttemptID,
		AssignmentVersion: 1, FencingToken: 7, CatalogSHA256: testSHA,
		SourceSnapshotSHA256: testSHA, HostFacts: sampleHostFacts("linux", now),
	}
	if err := ack.Validate(); err != nil {
		t.Fatalf("valid ack failed: %v", err)
	}

	hb := Heartbeat{
		SchemaVersion: Version, AssignmentID: testAssignID, AttemptID: testAttemptID,
		AssignmentVersion: 1, FencingToken: 7, Phase: "executing", HostFacts: sampleHostFacts("linux", now),
	}
	if err := hb.Validate(); err != nil {
		t.Fatalf("valid heartbeat failed: %v", err)
	}
	hb.Phase = "unknown"
	if err := hb.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad heartbeat phase must fail")
	}

	hbr := HeartbeatResponse{SchemaVersion: Version, AssignmentVersion: 1, FencingToken: 7, Cancel: true}
	if err := hbr.ValidateFor(assign); err != nil {
		t.Fatalf("valid HeartbeatResponse failed: %v", err)
	}
	hbr.FencingToken = 99
	if err := hbr.ValidateFor(assign); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale HeartbeatResponse must fail")
	}

	acc := AcceptResponse{SchemaVersion: Version, AssignmentVersion: 1, FencingToken: 7, Accepted: true}
	if err := acc.ValidateFor(assign); err != nil {
		t.Fatalf("valid AcceptResponse failed: %v", err)
	}
	acc.Accepted = false
	if err := acc.ValidateFor(assign); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unaccepted AcceptResponse must fail")
	}

	logPayload := []byte("hello log\n")
	lc := LogChunk{
		SchemaVersion: Version, AssignmentID: testAssignID, AttemptID: testAttemptID,
		AssignmentVersion: 1, FencingToken: 7, Sequence: 1, Stream: "stdout",
		StepName: "build", DataBase64: base64.StdEncoding.EncodeToString(logPayload),
		SHA256: sha256Hex(logPayload),
	}
	if err := lc.Validate(); err != nil {
		t.Fatalf("valid LogChunk failed: %v", err)
	}
	lc.StepName = "bad\nstep"
	if err := lc.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unfileable step name must fail")
	}
}

func TestArtifactsAndSetInvariants(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

	for _, okPath := range []string{"report.json", "logs/uart/capture.txt", "a/b/c.bin"} {
		if !ValidArtifactPath(okPath) {
			t.Errorf("ValidArtifactPath(%q) = false, want true", okPath)
		}
	}
	for _, badPath := range []string{
		"", "/abs.txt", "dir/", "a/../b", "a/./b", "a//b", "CON", "dir/nul.txt",
		"dir/COM1.log", "dir/LPT9", "trailing.", `a\b`, "a:b", "has space.txt",
		strings.Repeat("a/", maxArtifactDepth+1) + "x",
	} {
		if ValidArtifactPath(badPath) {
			t.Errorf("ValidArtifactPath(%q) = true, want false", badPath)
		}
	}

	payload := []byte("artifact-payload-bytes")
	chunk := ArtifactChunk{
		SchemaVersion: Version, AssignmentID: testAssignID, AttemptID: testAttemptID,
		AssignmentVersion: 1, FencingToken: 7, StepName: "build", Path: "out/result.bin",
		Sequence: 1, Offset: 0, DataBase64: base64.StdEncoding.EncodeToString(payload),
		SHA256: sha256Hex(payload),
	}
	gotBytes, err := chunk.Bytes()
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("ArtifactChunk.Bytes failed: %v", err)
	}

	manifest := ArtifactManifest{
		SchemaVersion: Version, AssignmentID: testAssignID, AttemptID: testAttemptID,
		AssignmentVersion: 1, FencingToken: 7, StepName: "build", Path: "out/result.bin",
		TotalBytes: int64(len(payload)), SHA256: sha256Hex(payload),
		FinalSequence: 1, CapturedAt: now,
	}
	if err := manifest.Covers(chunk); err != nil {
		t.Fatalf("manifest.Covers valid chunk failed: %v", err)
	}

	// Final chunk not covering full TotalBytes must be refused by checkChunkLeavesRoomForTheChunksThatFollow.
	shortManifest := manifest
	shortManifest.TotalBytes = int64(len(payload)) + 10
	if err := shortManifest.Covers(chunk); !errors.Is(err, ErrInvalid) {
		t.Fatalf("incomplete final chunk coverage must fail")
	}

	// ValidateArtifactSet: valid pair, case collision, file/dir prefix collision, mixed attempt.
	m2 := manifest
	m2.Path = "out/summary.json"
	if err := ValidateArtifactSet([]ArtifactManifest{manifest, m2}); err != nil {
		t.Fatalf("valid artifact set failed: %v", err)
	}
	mCase := manifest
	mCase.Path = "OUT/RESULT.BIN"
	if err := ValidateArtifactSet([]ArtifactManifest{manifest, mCase}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("case-colliding paths must fail")
	}
	mNest := manifest
	mNest.Path = "out/result.bin/child.txt"
	if err := ValidateArtifactSet([]ArtifactManifest{manifest, mNest}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("file/dir prefix collision must fail")
	}
	mOther := m2
	mOther.AttemptID = testResID
	if err := ValidateArtifactSet([]ArtifactManifest{manifest, mOther}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mixed attempt set must fail")
	}
}

func TestTerminalReceiptInvariantsAndConcurrency(t *testing.T) {
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	base := sampleReceipt(now)
	if err := base.Validate(); err != nil {
		t.Fatalf("valid receipt failed: %v", err)
	}

	// Valid failed receipt with zero steps and no_step_executed.
	emptyFail := base
	emptyFail.Outcome = "failed"
	emptyFail.ChildExitCode = nil
	emptyFail.EvidenceComplete = false
	emptyFail.Steps = nil
	emptyFail.FinalLogSequence = 0
	emptyFail.ErrorCode = "no_step_executed"
	if err := emptyFail.Validate(); err != nil {
		t.Fatalf("valid empty failed receipt failed: %v", err)
	}

	exit1 := 1
	mutate := []struct {
		name string
		fn   func(*TerminalReceipt)
	}{
		{"host OS mismatch", func(r *TerminalReceipt) { r.HostFactsAtEnd = sampleHostFacts("windows", r.EndedAt) }},
		{"host Arch mismatch", func(r *TerminalReceipt) { r.HostFactsAtEnd.Arch = "arm64" }},
		{"host end before start", func(r *TerminalReceipt) { r.HostFactsAtEnd.CapturedAt = r.StartedAt.Add(-time.Second) }},
		{"succeeded with no steps", func(r *TerminalReceipt) { r.Steps = nil; r.FinalLogSequence = 0 }},
		{"complete evidence with no steps", func(r *TerminalReceipt) {
			r.Outcome = "failed"
			r.ChildExitCode = nil
			r.Steps = nil
			r.FinalLogSequence = 0
		}},
		{"duplicate step name", func(r *TerminalReceipt) {
			s2 := r.Steps[0]
			s2.StartedAt = r.Steps[0].EndedAt
			s2.EndedAt = s2.StartedAt.Add(time.Second)
			s2.DurationNS = int64(time.Second)
			r.EndedAt = s2.EndedAt
			r.DurationNS = int64(6 * time.Second)
			r.HostFactsAtEnd.CapturedAt = r.EndedAt
			r.FinalLogSequence = 2
			r.Steps = append(r.Steps, s2)
		}},
		{"failing step not last", func(r *TerminalReceipt) {
			r.Outcome = "failed"
			r.ChildExitCode = &exit1
			r.Steps[0].ExitCode = 1
			s2 := r.Steps[0]
			s2.Name = "after"
			s2.ExitCode = 0
			s2.StartedAt = r.Steps[0].EndedAt
			s2.EndedAt = s2.StartedAt.Add(time.Second)
			s2.DurationNS = int64(time.Second)
			r.EndedAt = s2.EndedAt
			r.DurationNS = int64(6 * time.Second)
			r.HostFactsAtEnd.CapturedAt = r.EndedAt
			r.FinalLogSequence = 2
			r.Steps = append(r.Steps, s2)
		}},
		{"child exit disagrees with last step", func(r *TerminalReceipt) { r.Outcome = "failed"; r.ChildExitCode = &exit1 }},
		{"attempt exceeds max deadline", func(r *TerminalReceipt) {
			over := maxAttemptSpan + clockDisagreement + time.Second
			r.EndedAt = r.StartedAt.Add(over)
			r.DurationNS = int64(over)
			r.HostFactsAtEnd.CapturedAt = r.EndedAt
		}},
		{"log sequence too small", func(r *TerminalReceipt) { r.FinalLogSequence = 0 }},
		{"unknown outcome", func(r *TerminalReceipt) { r.Outcome = "weird" }},
	}
	for _, tc := range mutate {
		r := sampleReceipt(now)
		tc.fn(&r)
		if err := r.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: expected ErrInvalid, got %v", tc.name, err)
		}
	}

	// Concurrent validation under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := base.Validate(); err != nil {
				t.Errorf("concurrent receipt Validate: %v", err)
			}
			if err := sampleAssignment(now).Validate(); err != nil {
				t.Errorf("concurrent assignment Validate: %v", err)
			}
		}()
	}
	wg.Wait()
}

func FuzzDecodeStrictAssignment(f *testing.F) {
	f.Add([]byte(`{"schema_version":2}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not-json`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		var a Assignment
		if err := DecodeStrict(bytes.NewReader(data), &a); err == nil {
			_ = a.Validate()
		}
	})
}

func FuzzValidArtifactPath(f *testing.F) {
	f.Add("logs/uart.txt")
	f.Add("../escape")
	f.Add("CON.txt")
	f.Fuzz(func(t *testing.T, value string) {
		if ValidArtifactPath(value) {
			if value == "" || strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") || strings.ContainsAny(value, `\:*?"<>|`) {
				t.Fatalf("accepted unsafe artifact path %q", value)
			}
			for _, seg := range strings.Split(value, "/") {
				if seg == "" || seg == "." || seg == ".." {
					t.Fatalf("accepted unsafe artifact segment in %q", value)
				}
			}
		}
	})
}

func FuzzValidIDAndCommit(f *testing.F) {
	f.Add(testAssignID)
	f.Add(testCommit)
	f.Add("")
	f.Fuzz(func(t *testing.T, value string) {
		if ValidID(value) && len(value) != 36 {
			t.Fatalf("ValidID accepted len %d", len(value))
		}
		if ValidCommit(value) && len(value) != 40 && len(value) != 64 {
			t.Fatalf("ValidCommit accepted len %d", len(value))
		}
	})
}
