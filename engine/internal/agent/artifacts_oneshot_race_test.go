// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/executor"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

func writeAgentTestMTLSFiles(t *testing.T, notAfter time.Time) (caPath, certPath, keyPath string) {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agent-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPath = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "agent-test-client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, "client.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath = filepath.Join(dir, "client.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return caPath, certPath, keyPath
}

func setRepoCatalogEnv(t *testing.T) *catalog.Catalog {
	t.Helper()
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	path, digest, defs, err := catalog.DiscoverLocal(repoRoot)
	if err != nil {
		t.Fatalf("catalog.DiscoverLocal: %v", err)
	}
	t.Setenv("RA8_CI_CATALOG_FILE", path)
	t.Setenv("RA8_CI_CATALOG_SHA256", digest)
	return defs
}

func validAgentHostFacts(at time.Time) protocol.HostFacts {
	facts := sampleHostFacts(at)
	facts.LoadKind = "linux_load1"
	return facts
}

func TestAgentNewValidationAndMTLSSetup(t *testing.T) {
	setRepoCatalogEnv(t)
	caPath, certPath, keyPath := writeAgentTestMTLSFiles(t, time.Now().UTC().Add(24*time.Hour))
	root := t.TempDir()

	badConfigs := []Config{
		{ServerURL: "http://ci.example:8443", CAFile: caPath, CertFile: certPath, KeyFile: keyPath, Root: root},
		{ServerURL: "https://user@ci.example:8443", CAFile: caPath, CertFile: certPath, KeyFile: keyPath, Root: root},
		{ServerURL: "https://ci.example:8443/subpath", CAFile: caPath, CertFile: certPath, KeyFile: keyPath, Root: root},
		{ServerURL: "https://ci.example:8443?q=1", CAFile: caPath, CertFile: certPath, KeyFile: keyPath, Root: root},
		{ServerURL: "https://ci.example:8443", CAFile: "", CertFile: certPath, KeyFile: keyPath, Root: root},
		{ServerURL: "https://ci.example:8443", CAFile: filepath.Join(root, "missing.pem"), CertFile: certPath, KeyFile: keyPath, Root: root},
		{ServerURL: "https://ci.example:8443", CAFile: caPath, CertFile: certPath, KeyFile: keyPath, Root: root, PollWait: -time.Second},
		{ServerURL: "https://ci.example:8443", CAFile: caPath, CertFile: certPath, KeyFile: keyPath, Root: root, PollWait: 26 * time.Second},
	}
	for i, cfg := range badConfigs {
		if _, err := New(cfg); err == nil {
			t.Fatalf("badConfigs[%d] unexpectedly succeeded", i)
		}
	}

	ag, err := New(Config{
		ServerURL: "https://ci.example:8443/",
		CAFile:    caPath,
		CertFile:  certPath,
		KeyFile:   keyPath,
		Root:      root,
	})
	if err != nil {
		t.Fatalf("New valid config failed: %v", err)
	}
	if ag.base != "https://ci.example:8443" || ag.pollWait != defaultPollWait {
		t.Fatalf("unexpected agent defaults: base=%q pollWait=%v", ag.base, ag.pollWait)
	}
	if ag.beatInterval() != heartbeatInterval || ag.flushWindow() != logFlushWindow {
		t.Fatalf("unexpected intervals: beat=%v flush=%v", ag.beatInterval(), ag.flushWindow())
	}
	ag.beat = 50 * time.Millisecond
	ag.flush = 75 * time.Millisecond
	if ag.beatInterval() != 50*time.Millisecond || ag.flushWindow() != 75*time.Millisecond {
		t.Fatal("custom beat/flush intervals not honored")
	}
	if ag.authorities == nil || ag.authorities() != nil {
		t.Fatal("expected valid authorities callback")
	}
}

func TestAgentEndHostFactsAndWithoutEndReading(t *testing.T) {
	now := time.Now().UTC()
	start := validAgentHostFacts(now)
	later := validAgentHostFacts(now.Add(5 * time.Second))
	earlier := validAgentHostFacts(now.Add(-5 * time.Second))

	if got, ok := endHostFacts(start, later, errors.New("proc err")); ok || !got.CapturedAt.Equal(start.CapturedAt) {
		t.Fatalf("err case: got=%+v ok=%v", got, ok)
	}
	if got, ok := endHostFacts(start, protocol.HostFacts{}, nil); ok || !got.CapturedAt.Equal(start.CapturedAt) {
		t.Fatalf("invalid measured case: got=%+v ok=%v", got, ok)
	}
	if got, ok := endHostFacts(start, earlier, nil); ok || !got.CapturedAt.Equal(start.CapturedAt) {
		t.Fatalf("clock-backwards case: got=%+v ok=%v", got, ok)
	}
	if got, ok := endHostFacts(start, later, nil); !ok || !got.CapturedAt.Equal(later.CapturedAt) {
		t.Fatalf("valid measured case: got=%+v ok=%v", got, ok)
	}

	succeeded := protocol.TerminalReceipt{Outcome: "succeeded", EvidenceComplete: true}
	r1 := withoutEndReading(succeeded)
	if r1.EvidenceComplete || r1.Outcome != "failed" {
		t.Fatalf("withoutEndReading(succeeded) = %+v", r1)
	}
	timedOut := protocol.TerminalReceipt{Outcome: "timed_out", TimedOut: true, EvidenceComplete: true}
	r2 := withoutEndReading(timedOut)
	if r2.EvidenceComplete || r2.Outcome != "timed_out" {
		t.Fatalf("withoutEndReading(timed_out) = %+v", r2)
	}
}

func TestAgentArtifactCollectorAndUploaderLifecycle(t *testing.T) {
	assignment := sampleAssignment()
	now := func() time.Time { return time.Now().UTC() }

	if artifactStepName(executor.Result{}) != "" {
		t.Fatal("empty steps should yield empty artifactStepName")
	}
	res := executor.Result{Steps: []executor.StepResult{{Name: "build"}, {Name: ""}}}
	if artifactStepName(res) != "build" {
		t.Fatalf("artifactStepName = %q", artifactStepName(res))
	}
	if artifactsWanted(executor.Result{Cancelled: true, Steps: res.Steps}, []string{"out/a.bin"}) {
		t.Fatal("cancelled attempt must not want artifacts")
	}
	if !artifactsWanted(executor.Result{TimedOut: true, Steps: res.Steps}, []string{"out/a.bin"}) {
		t.Fatal("timed-out attempt with outputs should want artifacts")
	}
	if artifactChunkPath("att-1") != "/v1/attempts/att-1/artifacts/chunk" ||
		artifactManifestPath("att-1") != "/v1/attempts/att-1/artifacts/manifest" {
		t.Fatal("unexpected artifact endpoint paths")
	}

	// Nil & invalid guards
	if _, err := newArtifactUploader(nil, assignment); !errors.Is(err, errUnsafeAssignment) {
		t.Fatalf("nil agent uploader: %v", err)
	}
	var nilUploader *artifactUploader
	if manifests, err := nilUploader.status(); manifests != nil || err != nil {
		t.Fatalf("nil uploader status = %v, %v", manifests, err)
	}
	if err := nilUploader.send(context.Background(), protocol.ArtifactChunk{}); !errors.Is(err, errUnsafeAssignment) {
		t.Fatalf("nil uploader send: %v", err)
	}
	if err := nilUploader.Close(context.Background(), nil); !errors.Is(err, errUnsafeAssignment) {
		t.Fatalf("nil uploader Close: %v", err)
	}

	var mu sync.Mutex
	chunksSeen := make(map[string]int)
	manifestsSeen := make(map[string]protocol.ArtifactManifest)
	var transientFailOnce atomic.Bool
	transientFailOnce.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case artifactChunkPath(assignment.AttemptID):
			if transientFailOnce.CompareAndSwap(true, false) {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			var chunk protocol.ArtifactChunk
			if err := json.NewDecoder(r.Body).Decode(&chunk); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			chunksSeen[chunk.Path]++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{
				SchemaVersion:     protocol.Version,
				Accepted:          true,
				AssignmentVersion: assignment.AssignmentVersion,
				FencingToken:      assignment.FencingToken,
			})
		case artifactManifestPath(assignment.AttemptID):
			var manifest protocol.ArtifactManifest
			if err := json.NewDecoder(r.Body).Decode(&manifest); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			manifestsSeen[manifest.Path] = manifest
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{
				SchemaVersion:     protocol.Version,
				Accepted:          true,
				AssignmentVersion: assignment.AssignmentVersion,
				FencingToken:      assignment.FencingToken,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	root := t.TempDir()
	outDir := filepath.Join(root, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	multiChunk := bytes.Repeat([]byte("A"), protocol.MaxArtifactChunkBytes+17)
	if err := os.WriteFile(filepath.Join(outDir, "fw.bin"), multiChunk, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "a.log"), []byte("log-a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "empty.bin"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	ag := &Agent{base: srv.URL, root: root, client: srv.Client()}

	// Wrong-grant refusal on uploader
	up, err := newArtifactUploader(ag, assignment)
	if err != nil {
		t.Fatal(err)
	}
	badSum := sha256.Sum256([]byte("x"))
	wrongChunk := protocol.ArtifactChunk{
		SchemaVersion:     protocol.Version,
		AssignmentID:      "0195f200-0000-7000-8000-000000000099",
		AttemptID:         assignment.AttemptID,
		AssignmentVersion: assignment.AssignmentVersion,
		FencingToken:      assignment.FencingToken,
		StepName:          "build",
		Path:              "out/a.log",
		Sequence:          1,
		Offset:            0,
		DataBase64:        base64.StdEncoding.EncodeToString([]byte("x")),
		SHA256:            hex.EncodeToString(badSum[:]),
	}
	if err := up.send(context.Background(), wrongChunk); !errors.Is(err, errUnsafeArtifact) {
		t.Fatalf("wrong-grant chunk should fail errUnsafeArtifact, got %v", err)
	}
	up.record(errors.New("first"))
	up.record(errors.New("second"))
	if _, gotErr := up.status(); gotErr == nil || gotErr.Error() != "first" {
		t.Fatalf("uploader.record did not keep first error: %v", gotErr)
	}

	// End-to-end collectAttemptArtifacts (retries transient 500, skips missing, streams multi-chunk + glob)
	task := catalog.Task{Outputs: []string{"out/fw.bin", "out/*.log", "out/not-produced.bin"}}
	uploaded, err := ag.collectAttemptArtifacts(context.Background(), assignment, task, res, now)
	if err != nil {
		t.Fatalf("collectAttemptArtifacts failed: %v", err)
	}
	if len(uploaded) != 2 {
		t.Fatalf("expected 2 uploaded manifests, got %d", len(uploaded))
	}
	mu.Lock()
	fwChunks := chunksSeen["out/fw.bin"]
	fwManifest := manifestsSeen["out/fw.bin"]
	mu.Unlock()
	if fwChunks != 2 || fwManifest.TotalBytes != int64(len(multiChunk)) || fwManifest.FinalSequence != 2 {
		t.Fatalf("unexpected multi-chunk upload: chunks=%d manifest=%+v", fwChunks, fwManifest)
	}

	// Empty file & unsafe path refusals
	if _, err := ag.collectAttemptArtifacts(context.Background(), assignment, catalog.Task{Outputs: []string{"out/empty.bin"}}, res, now); !errors.Is(err, errUnsafeArtifact) {
		t.Fatalf("empty file should fail errUnsafeArtifact, got %v", err)
	}
	if _, err := ag.collectAttemptArtifacts(context.Background(), assignment, catalog.Task{Outputs: []string{"../escape.bin"}}, res, now); !errors.Is(err, errUnsafeArtifact) {
		t.Fatalf("escape path should fail errUnsafeArtifact, got %v", err)
	}
	if uploaded, err := ag.collectAttemptArtifacts(context.Background(), assignment, task, executor.Result{Cancelled: true, Steps: res.Steps}, now); err != nil || uploaded != nil {
		t.Fatalf("cancelled attempt should no-op: %v, %v", uploaded, err)
	}

	// Concurrent -race artifact collection across 6 goroutines
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m, cErr := ag.collectAttemptArtifacts(context.Background(), assignment, catalog.Task{Outputs: []string{"out/a.log"}}, res, now)
			if cErr != nil || len(m) != 1 {
				t.Errorf("concurrent collectAttemptArtifacts: %d, %v", len(m), cErr)
			}
		}()
	}
	wg.Wait()
}

func TestAgentOneShotRunReservationAndExecuteAttemptGuards(t *testing.T) {
	defs := setRepoCatalogEnv(t)

	var claimMode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/agents/me/claim" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch claimMode.Load() {
		case 0:
			w.WriteHeader(http.StatusNoContent)
		case 1:
			w.Header().Set("Content-Type", "application/json")
			a := sampleAssignment()
			a.ReservationID = "0195f200-0000-7000-8000-000000000002"
			_ = json.NewEncoder(w).Encode(a)
		case 2:
			w.Header().Set("Content-Type", "application/json")
			a := sampleAssignment()
			a.ReservationID = "0195f200-0000-7000-8000-000000000003"
			a.CatalogSHA256 = defs.Digest()
			_ = json.NewEncoder(w).Encode(a)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"schema_version":1}`))
		}
	}))
	defer srv.Close()

	var nilAgent *Agent
	if _, err := nilAgent.RunReservation(context.Background(), "0195f200-0000-7000-8000-000000000001"); !errors.Is(err, errServerProtocol) {
		t.Fatalf("nil agent RunReservation: %v", err)
	}
	ag := &Agent{
		base:    srv.URL,
		root:    t.TempDir(),
		client:  srv.Client(),
		catalog: defs,
	}
	if _, err := ag.RunReservation(context.Background(), "../bad"); !errors.Is(err, protocol.ErrInvalid) {
		t.Fatalf("invalid reservation ID: %v", err)
	}

	// Lapsed authorities check before claim
	ag.authorities = func() error { return errors.New("ca lapsed") }
	if _, err := ag.RunReservation(context.Background(), "0195f200-0000-7000-8000-000000000003"); !errors.Is(err, errServerProtocol) {
		t.Fatalf("lapsed authorities RunReservation: %v", err)
	}
	if _, err := ag.RunOnce(context.Background()); !errors.Is(err, errServerProtocol) {
		t.Fatalf("lapsed authorities RunOnce: %v", err)
	}
	ag.authorities = nil

	// 204 -> errNoReservationAssignment
	claimMode.Store(0)
	if _, err := ag.RunReservation(context.Background(), "0195f200-0000-7000-8000-000000000003"); !errors.Is(err, errNoReservationAssignment) {
		t.Fatalf("expected errNoReservationAssignment, got %v", err)
	}

	// Reservation mismatch on claimReservation & RunOnce unbound receiving reservation grant
	claimMode.Store(1)
	if _, err := ag.RunReservation(context.Background(), "0195f200-0000-7000-8000-000000000003"); !errors.Is(err, errUnsafeAssignment) {
		t.Fatalf("reservation mismatch expected errUnsafeAssignment, got %v", err)
	}
	if assigned, err := ag.RunOnce(context.Background()); !assigned || !errors.Is(err, errUnsafeAssignment) {
		t.Fatalf("unbound RunOnce receiving reservation grant: assigned=%v err=%v", assigned, err)
	}

	// Invalid grant on claimReservation
	claimMode.Store(3)
	if _, err := ag.RunReservation(context.Background(), "0195f200-0000-7000-8000-000000000003"); !errors.Is(err, errUnsafeAssignment) {
		t.Fatalf("invalid grant expected errUnsafeAssignment, got %v", err)
	}

	// executeAttempt with unapproved task name
	claimMode.Store(2)
	outcome, err := ag.RunReservation(context.Background(), "0195f200-0000-7000-8000-000000000003")
	if !errors.Is(err, errUnsafeAssignment) || outcome.ReceiptAccepted || outcome.AssignmentID == "" {
		t.Fatalf("unapproved task executeAttempt: outcome=%+v err=%v", outcome, err)
	}

	// executeAttempt with a real catalog task fails cleanly at source.Verify (temp dir is not a git repo)
	var approvedTask catalog.Task
	for _, name := range defs.Names() {
		candidate, ok := defs.Task(name)
		if ok && candidate.WorkerScopeAllowed(false) && candidate.SupportsOS("linux") {
			approvedTask = candidate
			break
		}
	}
	if approvedTask.Name != "" {
		a := sampleAssignment()
		a.Task = protocol.TaskRef{Name: approvedTask.Name, Version: approvedTask.Version}
		a.CatalogSHA256 = defs.Digest()
		if _, accepted, err := ag.executeAttempt(context.Background(), a); accepted || !errors.Is(err, errUnsafeAssignment) {
			t.Fatalf("source verify failure expected errUnsafeAssignment, got accepted=%v err=%v", accepted, err)
		}
		a.RemainingMS = 100
		if _, accepted, err := ag.executeAttempt(context.Background(), a); accepted || !errors.Is(err, errUnsafeAssignment) {
			t.Fatalf("exhausted budget expected errUnsafeAssignment, got accepted=%v err=%v", accepted, err)
		}
	}
}

func FuzzArtifactStepAndUploaderPaths(f *testing.F) {
	f.Add("build", "out/fw.bin", 200, int64(5), false)
	f.Add("", "../escape", 503, int64(-10), true)
	f.Add("verify", "out/*.elf", 404, int64(0), false)

	root := f.TempDir()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	start := validAgentHostFacts(now)

	f.Fuzz(func(t *testing.T, stepName, output string, status int, deltaSec int64, cancelled bool) {
		res := executor.Result{
			Cancelled: cancelled,
			Steps:     []executor.StepResult{{Name: stepName}},
		}
		gotName := artifactStepName(res)
		if gotName != stepName {
			t.Fatalf("artifactStepName = %q, want %q", gotName, stepName)
		}
		if cancelled && artifactsWanted(res, []string{output}) {
			t.Fatal("cancelled attempt should never want artifacts")
		}
		if retryableEvidence(status) != (status == 0 || status >= 500) {
			t.Fatalf("retryableEvidence(%d) contract broken", status)
		}
		collector := &artifactCollector{root: root}
		matches, err := collector.expandOutput(output)
		if err == nil {
			for _, m := range matches {
				if m == ".." || strings.HasPrefix(m, "../") {
					t.Fatalf("expandOutput escaped checkout: %q", m)
				}
			}
		}
		measured := validAgentHostFacts(now.Add(time.Duration(deltaSec) * time.Second))
		facts, ok := endHostFacts(start, measured, nil)
		if deltaSec < 0 && ok {
			t.Fatal("clock backwards must not be accepted as measured end")
		}
		if !ok && !facts.CapturedAt.Equal(start.CapturedAt) {
			t.Fatal("fallback endHostFacts must return start reading")
		}
		rec := withoutEndReading(protocol.TerminalReceipt{Outcome: "succeeded", EvidenceComplete: true})
		if rec.EvidenceComplete || rec.Outcome != "failed" {
			t.Fatalf("withoutEndReading invariant violated: %+v", rec)
		}
	})
}
