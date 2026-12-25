// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/runapi"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubAuthorizerW30 struct {
	principal string
	err       error
}

func (a stubAuthorizerW30) Authorize(*http.Request, string, string) (string, error) {
	return a.principal, a.err
}

type stubRunnerVMLookupW30 struct {
	mu  sync.RWMutex
	vm  store.RunnerVM
	err error
}

func (l *stubRunnerVMLookupW30) GetRunnerVM(_ context.Context, _ string) (store.RunnerVM, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.vm, l.err
}

func (l *stubRunnerVMLookupW30) set(vm store.RunnerVM, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.vm = vm
	l.err = err
}

type stubDenialAuditorW30 struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (a *stubDenialAuditorW30) AuditDenied(_ context.Context, actor, action, target string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, actor+"|"+action+"|"+target)
	return a.err
}

func (a *stubDenialAuditorW30) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.calls)
}

func reviewedCatalogW30(tb testing.TB) *catalog.Catalog {
	tb.Helper()
	raw := []byte(reviewableManifest)
	canonical, err := catalog.CanonicalJSON(raw)
	if err != nil {
		tb.Fatalf("canonicalize reviewable manifest: %v", err)
	}
	digest := sha256.Sum256(canonical)
	cat, err := catalog.Parse(raw, hex.EncodeToString(digest[:]))
	if err != nil {
		tb.Fatalf("parse reviewable manifest: %v", err)
	}
	return cat
}

func makeLeafCertW30(t *testing.T, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3030),
		Subject:      pkix.Name{CommonName: "w30-agent.example.invalid"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func verifiedTLSStateW30(cert *x509.Certificate) *tls.ConnectionState {
	return &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
		VerifiedChains:   [][]*x509.Certificate{{cert}},
	}
}

func newHILUploadTestServerW30(t *testing.T, maxFileBytes int64) (*Server, *stubRunnerVMLookupW30, *stubDenialAuditorW30, []byte) {
	t.Helper()
	cat := reviewedCatalogW30(t)
	hs, err := hilstore.New(hilstore.Config{
		RootDir:       t.TempDir(),
		MaxFileBytes:  maxFileBytes,
		MaxTotalBytes: maxFileBytes * 16,
		TTL:           time.Hour,
	})
	if err != nil {
		t.Fatalf("hilstore.New: %v", err)
	}
	uploadKey := bytes.Repeat([]byte{0x5a}, hilstore.MinKeyBytes)
	lookup := &stubRunnerVMLookupW30{}
	auditor := &stubDenialAuditorW30{}
	dep := Deployment{
		BoardRepositories: map[string]string{
			"ek-ra8d2": "bsikar/ra8-firmware",
		},
		HILArtifacts:         hs,
		HILUploadKey:         uploadKey,
		HILUploadAllowedRefs: []string{"refs/heads/main", "refs/heads/dev"},
	}
	srv, err := NewWithDeployment(&store.Store{}, cat, nil, "", dep)
	if err != nil {
		t.Fatalf("NewWithDeployment: %v", err)
	}
	srv.runnerLookup = lookup
	srv.audit = auditor
	srv.auth = stubAuthorizerW30{principal: "hil-tester"}
	return srv, lookup, auditor, uploadKey
}

func TestPutHILArtifactUploadAndCommitMatrixW30(t *testing.T) {
	const (
		owner   = "bsikar"
		repo    = "ra8-firmware"
		boardID = "ek-ra8d2"
		runID   = "9001"
		sha40   = "0123456789abcdef0123456789abcdef01234567"
		resID   = "0196f800-0000-7000-8000-000000000301"
	)
	srv, lookup, auditor, uploadKey := newHILUploadTestServerW30(t, 4096)
	now := time.Now().UTC()
	validClaims := hilstore.UploadTokenClaims{
		Version:       1,
		ReservationID: resID,
		Repository:    owner + "/" + repo,
		WorkflowRunID: 9001,
		CommitSHA:     sha40,
		ExpiresAt:     now.Add(10 * time.Minute).Unix(),
	}
	validTok, err := hilstore.SignUploadToken(uploadKey, validClaims)
	if err != nil {
		t.Fatalf("SignUploadToken: %v", err)
	}
	expiredClaims := validClaims
	expiredClaims.ExpiresAt = now.Add(-1 * time.Minute).Unix()
	expiredTok, err := hilstore.SignUploadToken(uploadKey, expiredClaims)
	if err != nil {
		t.Fatalf("SignUploadToken(expired): %v", err)
	}
	wrongScopeClaims := validClaims
	wrongScopeClaims.WorkflowRunID = 9999
	wrongScopeTok, err := hilstore.SignUploadToken(uploadKey, wrongScopeClaims)
	if err != nil {
		t.Fatalf("SignUploadToken(wrongScope): %v", err)
	}

	activeVM := store.RunnerVM{
		ID: resID,
		RunnerVMInput: store.RunnerVMInput{
			Repository:    owner + "/" + repo,
			WorkflowRunID: 9001,
			WorkflowRef:   "refs/heads/main",
			CommitSHA:     sha40,
		},
		State: "running",
	}
	lookup.set(activeVM, nil)

	basePath := "/v1/hil-artifacts/" + owner + "/" + repo + "/" + boardID + "/" + runID + "/" + sha40 + "/firmware.bin"
	uploadHandler := srv.HILUploadHandler()

	// 1. Invalid route key -> 400.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/v1/hil-artifacts/"+owner+"/"+repo+"/"+boardID+"/"+runID+"/badsha/firmware.bin", strings.NewReader("abc"))
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid route key status = %d, want 400", rec.Code)
	}

	// 2. Unconfigured upload server -> 503.
	cat := reviewedCatalogW30(t)
	unconf, err := NewWithDeployment(&store.Store{}, cat, nil, "", Deployment{})
	if err != nil {
		t.Fatalf("NewWithDeployment(unconfigured): %v", err)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, basePath, strings.NewReader("abc"))
	unconf.HILUploadHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured upload status = %d, want 503", rec.Code)
	}

	// 3. Missing bearer token -> 401.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, basePath, strings.NewReader("abc"))
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing bearer status = %d, want 401", rec.Code)
	}

	// 4. Expired or tampered token -> 401.
	for _, tok := range []string{expiredTok, validTok + "tamper"} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPut, basePath, strings.NewReader("abc"))
		req.Header.Set("Authorization", "Bearer "+tok)
		uploadHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("invalid/expired token status = %d, want 401", rec.Code)
		}
	}

	// 5. Token scope mismatch -> 403.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, basePath, strings.NewReader("abc"))
	req.Header.Set("Authorization", "Bearer "+wrongScopeTok)
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("scope mismatch status = %d, want 403", rec.Code)
	}

	// 6. Unmapped board -> 403.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/v1/hil-artifacts/"+owner+"/"+repo+"/fpb-ra4t1/"+runID+"/"+sha40+"/firmware.bin", strings.NewReader("abc"))
	req.Header.Set("Authorization", "Bearer "+validTok)
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unmapped board status = %d, want 403", rec.Code)
	}

	// 7. runnerLookup ErrUnavailable -> 503; ErrNotFound -> 403.
	lookup.set(store.RunnerVM{}, store.ErrUnavailable)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, basePath, strings.NewReader("abc"))
	req.Header.Set("Authorization", "Bearer "+validTok)
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("lookup unavailable status = %d, want 503", rec.Code)
	}

	lookup.set(store.RunnerVM{}, store.ErrNotFound)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, basePath, strings.NewReader("abc"))
	req.Header.Set("Authorization", "Bearer "+validTok)
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("lookup not found status = %d, want 403", rec.Code)
	}

	// 8. Ineligible VM states / cleanup / ended / non-allowlisted WorkflowRef -> 403.
	ended := now.Add(-time.Second)
	ineligibleCases := []store.RunnerVM{
		func() store.RunnerVM { v := activeVM; v.State = "released"; return v }(),
		func() store.RunnerVM { v := activeVM; v.CleanupRequested = true; return v }(),
		func() store.RunnerVM { v := activeVM; v.EndedAt = &ended; return v }(),
		func() store.RunnerVM { v := activeVM; v.WorkflowRef = "refs/heads/untrusted"; return v }(),
	}
	for i, vm := range ineligibleCases {
		lookup.set(vm, nil)
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPut, basePath, strings.NewReader("abc"))
		req.Header.Set("Authorization", "Bearer "+validTok)
		uploadHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("ineligible case %d status = %d, want 403", i, rec.Code)
		}
	}

	// 9. Restore active VM and exercise commitHILArtifactPut.
	lookup.set(activeVM, nil)
	payload := []byte("ra8-hil-firmware-image-bytes-w30")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, basePath, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+validTok)
	req.Header.Set("X-Artifact-SHA256", strings.Repeat("0", 64))
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("digest mismatch status = %d, want 400", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, basePath, bytes.NewReader(bytes.Repeat([]byte{'A'}, 5000)))
	req.Header.Set("Authorization", "Bearer "+validTok)
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload status = %d, want 413", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, basePath, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+validTok)
	req.Header.Set("X-Artifact-SHA256", digest)
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("valid upload status = %d, body = %s, want 201", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, basePath, bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+validTok)
	req.Header.Set("X-Artifact-SHA256", digest)
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("idempotent re-upload status = %d, want 200", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, basePath, strings.NewReader("different-bytes"))
	req.Header.Set("Authorization", "Bearer "+validTok)
	uploadHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("conflict upload status = %d, want 409", rec.Code)
	}

	// 10. Upload .json artifact via mTLS PUT and verify GET + HEAD headers.
	jsonPath := "/v1/hil-artifacts/" + owner + "/" + repo + "/" + boardID + "/" + runID + "/" + sha40 + "/manifest.json"
	jsonBody := []byte(`{"image":"ok"}`)
	jsonSum := sha256.Sum256(jsonBody)
	jsonDigest := hex.EncodeToString(jsonSum[:])

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, jsonPath, bytes.NewReader(jsonBody))
	req.Header.Set("X-Artifact-SHA256", jsonDigest)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("mTLS PUT json status = %d, want 201", rec.Code)
	}

	for _, tc := range []struct {
		method string
		path   string
		wantCT string
		wantSH string
	}{
		{http.MethodGet, basePath, "application/octet-stream", digest},
		{http.MethodHead, basePath, "application/octet-stream", digest},
		{http.MethodGet, jsonPath, "application/json", jsonDigest},
	} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(tc.method, tc.path, nil)
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s status = %d, want 200", tc.method, tc.path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != tc.wantCT {
			t.Fatalf("%s %s Content-Type = %q, want %q", tc.method, tc.path, got, tc.wantCT)
		}
		if got := rec.Header().Get("X-Artifact-SHA256"); got != tc.wantSH {
			t.Fatalf("%s %s X-Artifact-SHA256 = %q, want %q", tc.method, tc.path, got, tc.wantSH)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s %s Cache-Control = %q, want no-store", tc.method, tc.path, got)
		}
	}

	// Missing artifact -> 404; unbound board on mTLS GET & PUT -> 404.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/hil-artifacts/"+owner+"/"+repo+"/"+boardID+"/"+runID+"/"+sha40+"/absent.bin", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing artifact GET status = %d, want 404", rec.Code)
	}
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(method, "/v1/hil-artifacts/"+owner+"/"+repo+"/fpb-ra4t1/"+runID+"/"+sha40+"/absent.bin", strings.NewReader("x"))
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unbound board %s status = %d, want 404", method, rec.Code)
		}
	}
	if auditor.count() == 0 {
		t.Fatal("expected denial audits to be recorded")
	}
}

func TestAgentValidPayloadStorePathsAndCreateRunW30(t *testing.T) {
	cat := reviewedCatalogW30(t)
	const (
		assignID  = "0196f800-0000-7000-8000-000000000310"
		attemptID = "0196f800-0000-7000-8000-000000000311"
		resID     = "0196f800-0000-7000-8000-000000000312"
		commit40  = "abcdef0123456789abcdef0123456789abcdef01"
	)
	sha64 := strings.Repeat("a", 64)
	srv, err := newWithOptions(&store.Store{}, cat, nil, commit40)
	if err != nil {
		t.Fatalf("newWithOptions: %v", err)
	}
	auditor := &stubDenialAuditorW30{}
	srv.audit = auditor
	srv.auth = stubAuthorizerW30{principal: "submitter-w30"}

	now := time.Now().UTC()
	validCert := makeLeafCertW30(t, now.Add(-time.Hour), now.Add(time.Hour))
	expiredCert := makeLeafCertW30(t, now.Add(-2*time.Hour), now.Add(-time.Minute))
	tlsValid := verifiedTLSStateW30(validCert)

	hostFacts := protocol.HostFacts{
		Cores:        4,
		RAMBytes:     8 << 30,
		RAMFreeBytes: 4 << 30,
		Load1:        0.5,
		LoadKind:     "linux_load1",
		OS:           "linux",
		Arch:         "amd64",
		CapturedAt:   now.Add(-2 * time.Second),
	}
	endFacts := hostFacts
	endFacts.CapturedAt = now

	logRaw := []byte("build step output\n")
	logSum := sha256.Sum256(logRaw)
	logDigest := hex.EncodeToString(logSum[:])
	logB64 := base64.StdEncoding.EncodeToString(logRaw)

	exitZero := 0
	emptySum := sha256.Sum256(nil)
	emptyDigest := hex.EncodeToString(emptySum[:])

	agentCalls := []struct {
		name string
		path string
		body any
	}{
		{
			name: "claim_plain",
			path: "/v1/agents/me/claim",
			body: protocol.ClaimRequest{
				SchemaVersion: protocol.Version,
				HostFacts:     hostFacts,
				PollWaitMS:    100,
			},
		},
		{
			name: "claim_reservation",
			path: "/v1/agents/me/claim",
			body: protocol.ClaimRequest{
				SchemaVersion:    protocol.Version,
				HostFacts:        hostFacts,
				PollWaitMS:       100,
				ReservationID:    resID,
				IsolatedWorktree: true,
			},
		},
		{
			name: "heartbeat",
			path: "/v1/agents/me/heartbeat",
			body: protocol.Heartbeat{
				SchemaVersion:     protocol.Version,
				AssignmentID:      assignID,
				AttemptID:         attemptID,
				AssignmentVersion: 1,
				FencingToken:      1,
				Phase:             "executing",
				HostFacts:         hostFacts,
			},
		},
		{
			name: "ack",
			path: "/v1/assignments/" + assignID + "/ack",
			body: protocol.Ack{
				SchemaVersion:        protocol.Version,
				AssignmentID:         assignID,
				AttemptID:            attemptID,
				AssignmentVersion:    1,
				FencingToken:         1,
				CatalogSHA256:        cat.Digest(),
				SourceSnapshotSHA256: sha64,
				HostFacts:            hostFacts,
			},
		},
		{
			name: "log",
			path: "/v1/attempts/" + attemptID + "/logs",
			body: protocol.LogChunk{
				SchemaVersion:     protocol.Version,
				AssignmentID:      assignID,
				AttemptID:         attemptID,
				AssignmentVersion: 1,
				FencingToken:      1,
				Sequence:          1,
				Stream:            "stdout",
				StepName:          "build",
				DataBase64:        logB64,
				SHA256:            logDigest,
			},
		},
		{
			name: "result",
			path: "/v1/attempts/" + attemptID + "/result",
			body: protocol.TerminalReceipt{
				SchemaVersion:        protocol.Version,
				AssignmentID:         assignID,
				AttemptID:            attemptID,
				AssignmentVersion:    1,
				FencingToken:         1,
				Outcome:              "succeeded",
				ChildExitCode:        &exitZero,
				EvidenceComplete:     true,
				StartedAt:            now.Add(-2 * time.Second),
				EndedAt:              now,
				DurationNS:           int64(2 * time.Second),
				FinalLogSequence:     1,
				CatalogSHA256:        cat.Digest(),
				SourceSnapshotSHA256: sha64,
				HostFactsAtStart:     hostFacts,
				HostFactsAtEnd:       endFacts,
				Steps: []protocol.StepSummary{{
					Name:         "build",
					StartedAt:    now.Add(-2 * time.Second),
					EndedAt:      now,
					DurationNS:   int64(2 * time.Second),
					ExitCode:     0,
					StdoutSHA256: emptyDigest,
					StderrSHA256: emptyDigest,
				}},
			},
		},
		{
			name: "artifact_chunk",
			path: "/v1/attempts/" + attemptID + "/artifacts/chunk",
			body: protocol.ArtifactChunk{
				SchemaVersion:     protocol.Version,
				AssignmentID:      assignID,
				AttemptID:         attemptID,
				AssignmentVersion: 1,
				FencingToken:      1,
				StepName:          "build",
				Path:              "zig-out/bin/app.elf",
				Sequence:          1,
				Offset:            0,
				DataBase64:        logB64,
				SHA256:            logDigest,
			},
		},
		{
			name: "artifact_manifest",
			path: "/v1/attempts/" + attemptID + "/artifacts/manifest",
			body: protocol.ArtifactManifest{
				SchemaVersion:     protocol.Version,
				AssignmentID:      assignID,
				AttemptID:         attemptID,
				AssignmentVersion: 1,
				FencingToken:      1,
				StepName:          "build",
				Path:              "zig-out/bin/app.elf",
				TotalBytes:        int64(len(logRaw)),
				SHA256:            logDigest,
				FinalSequence:     1,
				CapturedAt:        now,
			},
		},
	}

	for _, tc := range agentCalls {
		raw, err := json.Marshal(tc.body)
		if err != nil {
			t.Fatalf("%s marshal: %v", tc.name, err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.TLS = tlsValid
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable && rec.Code != http.StatusBadRequest {
			t.Fatalf("%s valid payload status = %d, body = %s", tc.name, rec.Code, rec.Body.String())
		}
	}

	// Direct agentFailure coverage: ErrDenied, ErrConflict (audit ok, audit error, nil auditor).
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/me/claim", nil)
	req.TLS = tlsValid
	rec := httptest.NewRecorder()
	srv.agentFailure(rec, req, "agent.claim", "agent", store.ErrDenied)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("agentFailure(ErrDenied) status = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	srv.agentFailure(rec, req, "agent.claim", "agent", store.ErrConflict)
	if rec.Code != http.StatusConflict {
		t.Fatalf("agentFailure(ErrConflict) status = %d, want 409", rec.Code)
	}
	auditor.err = errors.New("audit down")
	rec = httptest.NewRecorder()
	srv.agentFailure(rec, req, "agent.claim", "agent", store.ErrConflict)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("agentFailure(ErrConflict audit err) status = %d, want 503", rec.Code)
	}
	auditor.err = nil
	noAuditSrv := &Server{}
	rec = httptest.NewRecorder()
	noAuditSrv.agentFailure(rec, req, "agent.claim", "agent", store.ErrConflict)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("agentFailure(ErrConflict nil auditor) status = %d, want 503", rec.Code)
	}

	// mtlsAuthorizer coverage: nil store, expired cert, valid cert hitting nil-pool store.
	if _, err := (mtlsAuthorizer{}).Authorize(req, "bsikar/ra8-ci", "read"); !errors.Is(err, store.ErrDenied) {
		t.Fatalf("mtlsAuthorizer(nil store) err = %v, want ErrDenied", err)
	}
	auth := mtlsAuthorizer{Store: &store.Store{}}
	expiredReq := httptest.NewRequest(http.MethodGet, "/v1/runs", nil)
	expiredReq.TLS = verifiedTLSStateW30(expiredCert)
	if _, err := auth.Authorize(expiredReq, "bsikar/ra8-ci", "read"); !errors.Is(err, store.ErrDenied) {
		t.Fatalf("mtlsAuthorizer(expired) err = %v, want ErrDenied", err)
	}
	validReq := httptest.NewRequest(http.MethodGet, "/v1/runs", nil)
	validReq.TLS = tlsValid
	if _, err := auth.Authorize(validReq, "bsikar/ra8-ci", "read"); err == nil {
		t.Fatal("mtlsAuthorizer(nil pool) expected error, got nil")
	}

	// createRun coverage using zig-abi from reviewedCatalogW30.
	submit := runapi.SubmitRequest{
		Trigger:       "manual",
		CatalogDigest: cat.Digest(),
		Source: runapi.Source{
			Repository:     "bsikar/ra8-ci",
			Branch:         "main",
			CommitSHA:      commit40,
			SnapshotSHA256: sha64,
		},
		Tasks: []runapi.Task{{
			Key:  "t1",
			Name: "zig-abi",
		}},
	}
	submitBytes, _ := json.Marshal(submit)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/runs", bytes.NewReader(submitBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "idem-w30-valid-1")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("createRun valid payload status = %d, body = %s, want 503", rec.Code, rec.Body.String())
	}

	badDigest := submit
	badDigest.CatalogDigest = strings.Repeat("f", 64)
	badDigestBytes, _ := json.Marshal(badDigest)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/runs", bytes.NewReader(badDigestBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "idem-w30-digest")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("createRun digest mismatch status = %d, want 409", rec.Code)
	}

	unknownTask := submit
	unknownTask.Tasks = []runapi.Task{{Key: "t1", Name: "no-such-task-w30"}}
	unknownTaskBytes, _ := json.Marshal(unknownTask)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/runs", bytes.NewReader(unknownTaskBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "idem-w30-unknown")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("createRun unknown task status = %d, want 400", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/runs", bytes.NewReader(append(submitBytes, []byte("{}")...)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "idem-w30-trailing")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("createRun trailing JSON status = %d, want 400", rec.Code)
	}

	badRepo := submit
	badRepo.Source.Repository = "bad\nrepo"
	badRepoBytes, _ := json.Marshal(badRepo)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/runs", bytes.NewReader(badRepoBytes))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", "idem-w30-badrepo")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("createRun bad repo status = %d, want 400", rec.Code)
	}
}

func TestServerUploadAndAgentConcurrentRaceW30(t *testing.T) {
	const (
		owner   = "bsikar"
		repo    = "ra8-firmware"
		boardID = "ek-ra8d2"
		runID   = "9002"
		sha40   = "1111111111222222222233333333334444444444"
		resID   = "0196f800-0000-7000-8000-000000000320"
	)
	srv, lookup, _, uploadKey := newHILUploadTestServerW30(t, 4096)
	lookup.set(store.RunnerVM{
		ID: resID,
		RunnerVMInput: store.RunnerVMInput{
			Repository:    owner + "/" + repo,
			WorkflowRunID: 9002,
			WorkflowRef:   "refs/heads/dev",
			CommitSHA:     sha40,
		},
		State: "registered",
	}, nil)
	tok, err := hilstore.SignUploadToken(uploadKey, hilstore.UploadTokenClaims{
		Version:       1,
		ReservationID: resID,
		Repository:    owner + "/" + repo,
		WorkflowRunID: 9002,
		CommitSHA:     sha40,
		ExpiresAt:     time.Now().UTC().Add(15 * time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("SignUploadToken: %v", err)
	}
	payload := []byte("concurrent-artifact-bytes")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 16; i++ {
				name := "file.bin"
				if (worker+i)%2 == 1 {
					name = "report.json"
				}
				p := "/v1/hil-artifacts/" + owner + "/" + repo + "/" + boardID + "/" + runID + "/" + sha40 + "/" + name
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPut, p, bytes.NewReader(payload))
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("X-Artifact-SHA256", digest)
				srv.HILUploadHandler().ServeHTTP(rec, req)
				if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
					t.Errorf("worker %d iter %d upload status = %d", worker, i, rec.Code)
					return
				}
				rec2 := httptest.NewRecorder()
				req2 := httptest.NewRequest(http.MethodGet, p, nil)
				srv.Handler().ServeHTTP(rec2, req2)
				if rec2.Code != http.StatusOK {
					t.Errorf("worker %d iter %d get status = %d", worker, i, rec2.Code)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func FuzzServerUploadTokenAndClaimW30(f *testing.F) {
	f.Add("ek-ra8d2", "9001", "firmware.bin", "Bearer invalid", `{"schema_version":2}`)
	f.Add("../bad", "abc", "x.json", "", `not-json`)
	f.Add("fpb-ra4t1", "42", "manifest.json", "Basic xyz", `{"schema_version":2,"unknown":1}`)

	cat := reviewedCatalogW30(f)
	hs, err := hilstore.New(hilstore.Config{
		RootDir:       f.TempDir(),
		MaxFileBytes:  1024,
		MaxTotalBytes: 16384,
		TTL:           time.Hour,
	})
	if err != nil {
		f.Fatalf("hilstore.New: %v", err)
	}
	dep := Deployment{
		BoardRepositories:    map[string]string{"ek-ra8d2": "bsikar/ra8-firmware"},
		HILArtifacts:         hs,
		HILUploadKey:         bytes.Repeat([]byte{0x33}, hilstore.MinKeyBytes),
		HILUploadAllowedRefs: []string{"refs/heads/main"},
	}
	srv, err := NewWithDeployment(&store.Store{}, cat, nil, "", dep)
	if err != nil {
		f.Fatalf("NewWithDeployment: %v", err)
	}
	srv.runnerLookup = &stubRunnerVMLookupW30{err: store.ErrNotFound}
	srv.audit = &stubDenialAuditorW30{}

	f.Fuzz(func(t *testing.T, boardID, runID, name, authHdr, claimJSON string) {
		path := "/v1/hil-artifacts/bsikar/ra8-firmware/" + url.PathEscape(boardID) + "/" + url.PathEscape(runID) + "/0123456789abcdef0123456789abcdef01234567/" + url.PathEscape(name)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, path, strings.NewReader("payload"))
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		srv.HILUploadHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusMovedPermanently && rec.Code != http.StatusTemporaryRedirect && (rec.Code < 400 || rec.Code >= 600) {
			t.Fatalf("unexpected upload fuzz status %d", rec.Code)
		}

		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodPost, "/v1/agents/me/claim", strings.NewReader(claimJSON))
		req2.Header.Set("Content-Type", "application/json")
		srv.Handler().ServeHTTP(rec2, req2)
		if rec2.Code < 400 || rec2.Code >= 600 {
			t.Fatalf("unexpected claim fuzz status %d", rec2.Code)
		}
	})
}
