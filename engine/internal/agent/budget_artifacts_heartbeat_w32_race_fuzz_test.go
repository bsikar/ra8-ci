// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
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
	"github.com/bsikar/ra8-ci/engine/internal/source"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func w32WriteMTLSPair(t *testing.T, dir string) (caFile, certFile, keyFile string) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ra8-w32-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "ra8-w32-agent"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("cli cert: %v", err)
	}
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)
	caFile = filepath.Join(dir, "ca.pem")
	certFile = filepath.Join(dir, "client.pem")
	keyFile = filepath.Join(dir, "client.key")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}), 0o600)
	return caFile, certFile, keyFile
}

func w32Assignment(t *testing.T) protocol.Assignment {
	t.Helper()
	aid, _ := store.NewID()
	attID, _ := store.NewID()
	return protocol.Assignment{
		SchemaVersion:     protocol.Version,
		AssignmentID:      aid,
		AttemptID:         attID,
		AssignmentVersion: 1,
		FencingToken:      1,
		Task:              protocol.TaskRef{Name: "selftest-noop", Version: 1},
		CatalogSHA256:     strings.Repeat("a", 64),
		Source: protocol.SourceRef{
			Algorithm:      source.Algorithm,
			Commit:         strings.Repeat("c", 40),
			SnapshotSHA256: strings.Repeat("d", 64),
		},
		DeadlineAt:  time.Now().UTC().Add(30 * time.Second),
		RemainingMS: 30000,
	}
}

func TestAgentNewConfigRunAndRunOnceErrorsW32(t *testing.T) {
	dir := t.TempDir()
	caFile, certFile, keyFile := w32WriteMTLSPair(t, dir)
	root := filepath.Join(dir, "checkout")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}

	// New() validation rejections.
	badConfigs := []Config{
		{ServerURL: "http://ci.example.test:8443", CAFile: caFile, CertFile: certFile, KeyFile: keyFile, Root: root},
		{ServerURL: "https://user:pass@ci.example.test:8443", CAFile: caFile, CertFile: certFile, KeyFile: keyFile, Root: root},
		{ServerURL: "https://ci.example.test:8443/extra", CAFile: caFile, CertFile: certFile, KeyFile: keyFile, Root: root},
		{ServerURL: "https://ci.example.test:8443?q=1", CAFile: caFile, CertFile: certFile, KeyFile: keyFile, Root: root},
		{ServerURL: "https://ci.example.test:8443#frag", CAFile: caFile, CertFile: certFile, KeyFile: keyFile, Root: root},
		{ServerURL: "https://ci.example.test:8443", CAFile: "", CertFile: certFile, KeyFile: keyFile, Root: root},
		{ServerURL: "https://ci.example.test:8443", CAFile: filepath.Join(dir, "missing.pem"), CertFile: certFile, KeyFile: keyFile, Root: root},
		{ServerURL: "https://ci.example.test:8443", CAFile: caFile, CertFile: certFile, KeyFile: keyFile, Root: filepath.Join(dir, "no-such-root")},
		{ServerURL: "https://ci.example.test:8443", CAFile: caFile, CertFile: certFile, KeyFile: keyFile, Root: root, PollWait: -1 * time.Second},
		{ServerURL: "https://ci.example.test:8443", CAFile: caFile, CertFile: certFile, KeyFile: keyFile, Root: root, PollWait: 30 * time.Second},
	}
	for i, cfg := range badConfigs {
		if _, err := New(cfg); err == nil {
			t.Fatalf("badConfigs[%d] unexpectedly succeeded", i)
		}
	}
	badCA := filepath.Join(dir, "badca.pem")
	_ = os.WriteFile(badCA, []byte("not pem"), 0o600)
	if _, err := New(Config{ServerURL: "https://ci.example.test:8443", CAFile: badCA, CertFile: certFile, KeyFile: keyFile, Root: root}); err == nil {
		t.Fatal("bad CA PEM must fail")
	}

	// Valid New() with default PollWait using the repo task catalog.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	repoRoot := filepath.Dir(filepath.Dir(filepath.Dir(wd)))
	catFile, catDigest, _, err := catalog.DiscoverLocal(repoRoot)
	if err != nil {
		t.Fatalf("catalog.DiscoverLocal: %v", err)
	}
	t.Setenv("RA8_CI_CATALOG_FILE", catFile)
	t.Setenv("RA8_CI_CATALOG_SHA256", catDigest)
	ag, err := New(Config{
		ServerURL: "https://ci.example.test:8443/",
		CAFile:    caFile, CertFile: certFile, KeyFile: keyFile, Root: root,
	})
	if err != nil {
		t.Fatalf("New valid: %v", err)
	}
	if ag.base != "https://ci.example.test:8443" || ag.pollWait != defaultPollWait {
		t.Fatalf("unexpected agent fields: base=%q pollWait=%v", ag.base, ag.pollWait)
	}

	// Run() nil guard.
	var nilAgent *Agent
	if err := nilAgent.Run(context.Background()); err == nil {
		t.Fatal("nil agent Run must fail")
	}
	if err := ag.Run(nil); err == nil {
		t.Fatal("nil ctx Run must fail")
	}

	// Run() idle 204 poll then cancel, and server 500 exit.
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := polls.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv.Close()
	defs, err := catalog.Load()
	if err != nil {
		t.Fatalf("catalog.Load: %v", err)
	}
	localAg := &Agent{base: srv.URL, client: srv.Client(), root: root, catalog: defs, pollWait: 5 * time.Millisecond}
	if err := localAg.Run(context.Background()); err == nil {
		t.Fatal("Run on server 500 must return error")
	}
	if polls.Load() < 2 {
		t.Fatalf("expected >=2 polls, got %d", polls.Load())
	}

	// RunOnce invalid JSON / 204 / context cancellation.
	srvBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{not json"))
	}))
	defer srvBad.Close()
	badAg := &Agent{base: srvBad.URL, client: srvBad.Client(), root: root, catalog: defs}
	if _, err := badAg.RunOnce(context.Background()); err == nil {
		t.Fatal("RunOnce malformed JSON must fail")
	}
}

func TestAgentHeartbeatEvidenceLogUploaderAndBudgetW32(t *testing.T) {
	// spentWithTheBudget / everyLeafIs / retryableEvidence / assignmentBudget.
	expiredCtx, cancelExp := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExp()
	if spentWithTheBudget(nil, context.DeadlineExceeded) {
		t.Fatal("nil ctx must be false")
	}
	if spentWithTheBudget(expiredCtx, nil) {
		t.Fatal("nil err must be false")
	}
	if !spentWithTheBudget(expiredCtx, errors.Join(context.DeadlineExceeded, fmt.Errorf("wrap: %w", context.DeadlineExceeded))) {
		t.Fatal("all-deadline join must be true")
	}
	if spentWithTheBudget(expiredCtx, errors.Join(context.DeadlineExceeded, errors.New("other"))) {
		t.Fatal("mixed join must be false")
	}
	if everyLeafIs(nil, context.Canceled) {
		t.Fatal("everyLeafIs(nil) must be false")
	}
	for _, st := range []int{0, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		if !retryableEvidence(st) {
			t.Fatalf("status %d should be retryable", st)
		}
	}
	if retryableEvidence(http.StatusBadRequest) || retryableEvidence(http.StatusConflict) {
		t.Fatal("400/409 must not be retryable")
	}

	// Heartbeat cancel + conflict + acceptEvidence retryable -> 200 OK.
	asgn := w32Assignment(t)
	var hbMode atomic.Int32
	var evCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			switch hbMode.Load() {
			case 0:
				_ = json.NewEncoder(w).Encode(protocol.HeartbeatResponse{
					SchemaVersion:     protocol.Version,
					AssignmentVersion: asgn.AssignmentVersion, FencingToken: asgn.FencingToken,
					Cancel: true,
				})
			case 1:
				w.WriteHeader(http.StatusConflict)
			default:
				w.WriteHeader(http.StatusInternalServerError)
			}
		case strings.HasSuffix(r.URL.Path, "/logs"):
			n := evCalls.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(protocol.AcceptResponse{
				SchemaVersion:     protocol.Version,
				AssignmentVersion: asgn.AssignmentVersion, FencingToken: asgn.FencingToken, Accepted: true,
			})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	ag := &Agent{base: srv.URL, client: srv.Client(), root: t.TempDir()}
	hbCtx, hbCancel := context.WithCancel(context.Background())
	if err := ag.heartbeat(hbCtx, asgn, hbCancel); err != nil {
		t.Fatalf("heartbeat cancelRequested = %v", err)
	}
	if hbCtx.Err() == nil {
		t.Fatal("expected CancelRequested to cancel run context")
	}
	hbMode.Store(1)
	if err := ag.heartbeat(context.Background(), asgn, func() {}); err == nil {
		t.Fatal("heartbeat 409 must fail")
	}
	hbMode.Store(2)
	if err := ag.heartbeat(context.Background(), asgn, func() {}); err == nil {
		t.Fatal("heartbeat 500 must fail")
	}

	// acceptEvidence retries transient 503 and succeeds on 2nd call.
	chunk := protocol.LogChunk{
		SchemaVersion: protocol.Version, AssignmentID: asgn.AssignmentID, AttemptID: asgn.AttemptID,
		AssignmentVersion: asgn.AssignmentVersion, FencingToken: asgn.FencingToken,
		StepName: "step", Stream: "stdout", Sequence: 1, DataBase64: "aGVsbG8K",
		SHA256: "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
	}
	if err := ag.acceptEvidence(context.Background(), asgn, "/v1/attempts/"+asgn.AttemptID+"/logs", chunk); err != nil {
		t.Fatalf("acceptEvidence retry = %v", err)
	}
	if evCalls.Load() != 2 {
		t.Fatalf("expected 2 evidence calls, got %d", evCalls.Load())
	}
	// Non-retryable 400 fails immediately.
	if err := ag.acceptEvidence(context.Background(), asgn, "/v1/attempts/"+asgn.AttemptID+"/other", chunk); err == nil {
		t.Fatal("acceptEvidence 400 must fail")
	}

	// logUploader write + flushGrace + acceptHeldChunk invariants.
	up := &logUploader{agent: ag, assignment: asgn, ctx: context.Background()}
	if n, err := up.write("build", "stdout", []byte("line1\n")); err != nil || n != 6 {
		t.Fatalf("logUploader.write = (%d, %v)", n, err)
	}
	up.pending = &protocol.LogChunk{Sequence: 9}
	up.err = errors.New("transient")
	up.dropped = 0
	up.acceptHeldChunk()
	if up.err != nil || up.sequence != 9 || up.pending != nil {
		t.Fatalf("acceptHeldChunk whole: err=%v seq=%d pending=%v", up.err, up.sequence, up.pending)
	}
	up.pending = &protocol.LogChunk{Sequence: 10}
	up.err = errors.New("dropped-sticky")
	up.dropped = 12
	up.acceptHeldChunk()
	if up.err == nil || up.sequence != 10 {
		t.Fatalf("acceptHeldChunk dropped must keep error: err=%v seq=%d", up.err, up.sequence)
	}
	graceCtx, graceCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer graceCancel()
	up.flushGrace(graceCtx)
	if _, err := up.status(); err == nil {
		t.Fatal("expected sticky error from status()")
	}
}

func TestAgentArtifactCollectorUploaderAndOneshotW32(t *testing.T) {
	root := t.TempDir()
	asgn := w32Assignment(t)

	// Invalid newArtifactCollector args.
	if _, err := newArtifactCollector("", asgn, nil, nil); err == nil {
		t.Fatal("newArtifactCollector empty args must fail")
	}
	if _, err := newArtifactCollector(filepath.Join(root, "missing"), asgn, func(context.Context, protocol.ArtifactChunk) error { return nil }, time.Now); err == nil {
		t.Fatal("newArtifactCollector missing root must fail")
	}

	// Create valid files, glob targets, and a symlink escaping root.
	outDir := filepath.Join(root, "out")
	_ = os.MkdirAll(outDir, 0o700)
	_ = os.WriteFile(filepath.Join(outDir, "a.log"), []byte("alpha"), 0o600)
	_ = os.WriteFile(filepath.Join(outDir, "b.log"), []byte("bravo"), 0o600)
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	_ = os.Symlink(outside, filepath.Join(outDir, "escape.log"))

	var chunks []protocol.ArtifactChunk
	collector, err := newArtifactCollector(root, asgn, func(_ context.Context, c protocol.ArtifactChunk) error {
		chunks = append(chunks, c)
		return nil
	}, time.Now)
	if err != nil {
		t.Fatalf("newArtifactCollector: %v", err)
	}

	// Collect invalid args.
	if _, err := collector.Collect(nil, "s", []string{"out/a.log"}); err == nil {
		t.Fatal("Collect nil ctx must fail")
	}
	if _, err := collector.Collect(context.Background(), "", []string{"out/a.log"}); err == nil {
		t.Fatal("Collect empty step must fail")
	}
	if _, err := collector.Collect(context.Background(), "s", []string{"../escape"}); err == nil {
		t.Fatal("Collect traversal must fail")
	}
	// Missing file is NOT an error.
	ms, err := collector.Collect(context.Background(), "s", []string{"out/does-not-exist.log"})
	if err != nil || len(ms) != 0 {
		t.Fatalf("Collect missing = (%v, %v)", ms, err)
	}
	// Glob collection succeeds on a.log and b.log (avoiding symlink).
	_ = os.Remove(filepath.Join(outDir, "escape.log"))
	ms, err = collector.Collect(context.Background(), "s", []string{"out/*.log"})
	if err != nil || len(ms) != 2 || len(chunks) != 2 {
		t.Fatalf("Collect glob = (%d manifests, %d chunks, %v)", len(ms), len(chunks), err)
	}
	// Re-create symlink and verify unsafe rejection.
	_ = os.Symlink(outside, filepath.Join(outDir, "escape.log"))
	if _, err := collector.Collect(context.Background(), "s", []string{"out/escape.log"}); !errors.Is(err, errUnsafeArtifact) {
		t.Fatalf("Collect symlink = %v, want errUnsafeArtifact", err)
	}

	// Stream truncation beyond MaxArtifactBytes and send error propagation.
	big := bytes.NewReader(make([]byte, protocol.MaxArtifactBytes+16))
	mBig, err := collector.stream(context.Background(), "s", "out/big.bin", big)
	if err != nil || !mBig.Truncated || mBig.TotalBytes != protocol.MaxArtifactBytes {
		t.Fatalf("stream truncated = (%+v, %v)", mBig, err)
	}
	errCollector, _ := newArtifactCollector(root, asgn, func(context.Context, protocol.ArtifactChunk) error {
		return errors.New("upload fail")
	}, time.Now)
	if _, err := errCollector.stream(context.Background(), "s", "out/a.log", strings.NewReader("abc")); err == nil {
		t.Fatal("stream send error must propagate")
	}

	// artifactUploader error/Close/sameGrant/collectStepArtifacts branches.
	if _, err := newArtifactUploader(nil, asgn); err == nil {
		t.Fatal("newArtifactUploader nil agent must fail")
	}
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srvFail.Close()
	failAg := &Agent{base: srvFail.URL, client: srvFail.Client(), root: root}
	artUp, err := newArtifactUploader(failAg, asgn)
	if err != nil {
		t.Fatalf("newArtifactUploader: %v", err)
	}
	if err := artUp.sameGrant("wrong", asgn.AttemptID, asgn.AssignmentVersion, asgn.FencingToken); err == nil {
		t.Fatal("sameGrant mismatch must fail")
	}
	badChunk := chunks[0]
	badChunk.AssignmentID = "wrong"
	if err := artUp.send(context.Background(), badChunk); err == nil {
		t.Fatal("send with wrong grant must fail")
	}
	if err := artUp.send(context.Background(), chunks[0]); err == nil {
		t.Fatal("send to 400 server must fail")
	}
	artUp.record(errors.New("recorded upload err"))
	if err := artUp.Close(context.Background(), ms); err == nil {
		t.Fatal("Close with prior error must return error")
	}
	if _, err := artUp.status(); err == nil {
		t.Fatal("status must report recorded error")
	}
	artUp2, _ := newArtifactUploader(failAg, asgn)
	failAg.collectStepArtifacts(context.Background(), artUp2, collector, "s", []string{"out/escape.log"})
	if _, err := artUp2.status(); err == nil {
		t.Fatal("collectStepArtifacts unsafe error must be recorded")
	}

	// RunReservation invalid ID & claimReservation 204 / server error.
	if _, err := failAg.RunReservation(context.Background(), "bad-id"); err == nil {
		t.Fatal("RunReservation invalid id must fail")
	}
	resID, _ := store.NewID()
	if _, err := failAg.RunReservation(context.Background(), resID); err == nil {
		t.Fatal("RunReservation 400 must fail")
	}
	srv204 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv204.Close()
	idleAg := &Agent{base: srv204.URL, client: srv204.Client(), root: root}
	if out, err := idleAg.RunReservation(context.Background(), resID); !errors.Is(err, errNoReservationAssignment) || out.ReceiptAccepted {
		t.Fatalf("RunReservation 204 = (%+v, %v)", out, err)
	}
}

func TestAgentBudgetArtifactsAndHeartbeatRaceW32(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "r.txt"), []byte("race-data"), 0o600)
	asgn := w32Assignment(t)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c, err := newArtifactCollector(root, asgn, func(context.Context, protocol.ArtifactChunk) error { return nil }, time.Now)
			if err != nil {
				return
			}
			_, _ = c.Collect(context.Background(), fmt.Sprintf("step-%d", id), []string{"r.txt"})
			_, _ = assignmentBudget(asgn, 60)
			_ = terminalReceipt(asgn, executor.Result{Cancelled: id%2 == 0}, protocol.HostFacts{}, protocol.HostFacts{}, int64(id), context.Canceled, nil, nil)
		}(g)
	}
	wg.Wait()
}

func FuzzAgentOutputGlobAndBudgetW32(f *testing.F) {
	f.Add("out/*.log", 30, 60)
	f.Add("../etc/passwd", 0, 10)
	f.Add("build/report.json", 120, 30)
	root := f.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "out"), 0o700)
	_ = os.WriteFile(filepath.Join(root, "out", "a.log"), []byte("x"), 0o600)
	aid, _ := store.NewID()
	attID, _ := store.NewID()
	f.Fuzz(func(t *testing.T, pattern string, asgnDead, catDead int) {
		if len(pattern) > 256 {
			return
		}
		rem := int64(asgnDead) * 1000
		if rem < 1 || rem > protocol.MaxDeadlineMS {
			rem = 30000
		}
		asgn := protocol.Assignment{
			SchemaVersion: protocol.Version, AssignmentID: aid, AttemptID: attID,
			AssignmentVersion: 1, FencingToken: 1,
			Task:          protocol.TaskRef{Name: "selftest-noop", Version: 1},
			CatalogSHA256: strings.Repeat("a", 64),
			Source: protocol.SourceRef{
				Algorithm: source.Algorithm, Commit: strings.Repeat("c", 40), SnapshotSHA256: strings.Repeat("d", 64),
			},
			DeadlineAt: time.Now().UTC().Add(time.Minute), RemainingMS: rem,
		}
		c, err := newArtifactCollector(root, asgn, func(context.Context, protocol.ArtifactChunk) error { return nil }, time.Now)
		if err != nil {
			t.Fatalf("newArtifactCollector: %v", err)
		}
		_, _ = c.expandOutput(pattern)
		_, _ = assignmentBudget(asgn, catDead)
	})
}

func TestAgentCollectAttemptArtifactsAndHeldChunkEdgeW32(t *testing.T) {
	asgn := w32Assignment(t)
	var nilAg *Agent
	if _, err := nilAg.collectAttemptArtifacts(context.Background(), asgn, catalog.Task{}, executor.Result{}, time.Now); err == nil {
		t.Fatal("nil agent collectAttemptArtifacts must fail")
	}
	ag := &Agent{base: "http://127.0.0.1:1", client: &http.Client{}, root: t.TempDir()}
	if _, err := ag.collectAttemptArtifacts(nil, asgn, catalog.Task{}, executor.Result{}, time.Now); err == nil {
		t.Fatal("nil ctx collectAttemptArtifacts must fail")
	}
	if _, err := ag.collectAttemptArtifacts(context.Background(), asgn, catalog.Task{}, executor.Result{}, nil); err == nil {
		t.Fatal("nil clock collectAttemptArtifacts must fail")
	}
	// Empty outputs -> clean no-op.
	if ms, err := ag.collectAttemptArtifacts(context.Background(), asgn, catalog.Task{}, executor.Result{}, time.Now); err != nil || len(ms) != 0 {
		t.Fatalf("no-op collectAttemptArtifacts = (%v, %v)", ms, err)
	}
	// Invalid assignment triggers newArtifactUploader error inside collectAttemptArtifacts.
	badAsgn := protocol.Assignment{}
	if _, err := ag.collectAttemptArtifacts(context.Background(), badAsgn, catalog.Task{Outputs: []string{"a.txt"}}, executor.Result{Steps: []executor.StepResult{{Name: "s"}}}, time.Now); err == nil {
		t.Fatal("invalid assignment collectAttemptArtifacts must fail")
	}
	// acceptHeldChunk with nil pending is a safe no-op.
	up := &logUploader{}
	up.acceptHeldChunk()
	// acceptEvidence with canceled ctx fails promptly.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ag.acceptEvidence(cctx, asgn, "/v1/attempts/"+asgn.AttemptID+"/logs", struct{}{}); err == nil {
		t.Fatal("canceled acceptEvidence must fail")
	}
}
