// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubHILAuthorizer struct {
	allowRead   bool
	allowSubmit bool
}

func (a stubHILAuthorizer) Authorize(_ *http.Request, repository, permission string) (string, error) {
	if repository != "bsikar/ra8-firmware" {
		return "", store.ErrDenied
	}
	switch permission {
	case store.PermissionRead:
		if a.allowRead {
			return "reader:test", nil
		}
	case store.PermissionSubmit:
		if a.allowSubmit {
			return "operator:test", nil
		}
	}
	return "", store.ErrDenied
}

type deniedEvent struct {
	actor  string
	action string
	target string
}

type stubHILAuditor struct {
	events []deniedEvent
}

func (a *stubHILAuditor) AuditDenied(_ context.Context, actor, action, target string) error {
	a.events = append(a.events, deniedEvent{actor: actor, action: action, target: target})
	return nil
}

type stubRunnerVMLookup struct {
	vms map[string]store.RunnerVM
}

func (l *stubRunnerVMLookup) GetRunnerVM(_ context.Context, reservationID string) (store.RunnerVM, error) {
	vm, ok := l.vms[reservationID]
	if !ok {
		return store.RunnerVM{}, store.ErrNotFound
	}
	return vm, nil
}

func newTestHILServer(t *testing.T, auth Authorizer, lookup runnerVMLookup, uploadKey []byte, allowedRefs []string) (*Server, *hilstore.Store, *stubHILAuditor) {
	t.Helper()
	hs, err := hilstore.New(hilstore.Config{
		RootDir:       filepath.Join(t.TempDir(), "hil-artifacts"),
		MaxFileBytes:  4096,
		MaxTotalBytes: 65536,
		TTL:           time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	aud := &stubHILAuditor{}
	srv := &Server{
		runnerLookup: lookup,
		audit:        aud,
		catalog:      reviewedCatalog(t),
		auth:         auth,
		mux:          http.NewServeMux(),
		uploadMux:    http.NewServeMux(),
		boardRepositories: map[string]string{
			"ek-ra8d2":  "bsikar/ra8-firmware",
			"fpb-ra8e1": "bsikar/ra8-firmware",
			"fpb-ra4t1": "bsikar/ra8-firmware",
		},
		hilStore:             hs,
		hilUploadKey:         uploadKey,
		hilUploadAllowedRefs: allowedRefs,
	}
	srv.registerHILArtifactRoutes()
	return srv, hs, aud
}

func TestHILArtifactMTLSReadWriteAndIsolation(t *testing.T) {
	sha := strings.Repeat("12", 20)
	path := "/v1/hil-artifacts/bsikar/ra8-firmware/ek-ra8d2/778899/" + sha + "/blink.elf"
	payload := []byte("ELF-BYTES")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	// Observer (read-only) cannot PUT.
	readOnlySrv, _, audRO := newTestHILServer(t, stubHILAuthorizer{allowRead: true, allowSubmit: false}, nil, nil, nil)
	req := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(payload))
	rec := httptest.NewRecorder()
	readOnlySrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("read-only PUT status = %d, want 404 denied", rec.Code)
	}
	if len(audRO.events) != 1 || audRO.events[0].action != "hil_artifact.write" {
		t.Fatalf("expected hil_artifact.write audit denial, got %+v", audRO.events)
	}

	// Operator can PUT once, repeat idempotently, fail on conflict, and read back with SHA header.
	srv, _, _ := newTestHILServer(t, stubHILAuthorizer{allowRead: true, allowSubmit: true}, nil, nil, nil)

	putReq := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(payload))
	putReq.Header.Set("X-Artifact-SHA256", digest)
	putRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusCreated {
		t.Fatalf("PUT status = %d, want 201 (%s)", putRec.Code, putRec.Body.String())
	}
	var putBody map[string]any
	if err := json.Unmarshal(putRec.Body.Bytes(), &putBody); err != nil {
		t.Fatalf("decode PUT body: %v", err)
	}
	if putBody["sha256"] != digest || putBody["already_exists"] != false {
		t.Fatalf("unexpected PUT JSON: %+v", putBody)
	}

	// Identical repeat returns 200.
	repReq := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(payload))
	repRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(repRec, repReq)
	if repRec.Code != http.StatusOK {
		t.Fatalf("repeat PUT status = %d, want 200", repRec.Code)
	}

	// Different bytes return 409 Conflict.
	confReq := httptest.NewRequest(http.MethodPut, path, strings.NewReader("OTHER"))
	confRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(confRec, confReq)
	if confRec.Code != http.StatusConflict {
		t.Fatalf("conflict PUT status = %d, want 409", confRec.Code)
	}

	// HEAD returns headers without body.
	headReq := httptest.NewRequest(http.MethodHead, path, nil)
	headRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Header().Get("X-Artifact-SHA256") != digest || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD mismatch: code=%d sha=%s len=%d", headRec.Code, headRec.Header().Get("X-Artifact-SHA256"), headRec.Body.Len())
	}

	// GET returns exact bytes and digest header.
	getReq := httptest.NewRequest(http.MethodGet, path, nil)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || !bytes.Equal(getRec.Body.Bytes(), payload) || getRec.Header().Get("X-Artifact-SHA256") != digest {
		t.Fatalf("GET mismatch: code=%d sha=%s body=%q", getRec.Code, getRec.Header().Get("X-Artifact-SHA256"), getRec.Body.String())
	}

	// Unbound board is denied.
	unboundReq := httptest.NewRequest(http.MethodGet, "/v1/hil-artifacts/bsikar/ra8-firmware/unknown-board/1/"+sha+"/blink.elf", nil)
	unboundRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(unboundRec, unboundReq)
	if unboundRec.Code != http.StatusNotFound {
		t.Fatalf("unbound board GET status = %d, want 404", unboundRec.Code)
	}
}

func TestHILArtifactUploadEndpointEnforcesTokenAndLiveVM(t *testing.T) {
	key := bytes.Repeat([]byte{0x7a}, 32)
	sha := strings.Repeat("ef", 20)
	resID := "01a2530f-dc99-7943-9382-53475b504a32"
	allowedRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	runID := int64(554433)

	lookup := &stubRunnerVMLookup{
		vms: map[string]store.RunnerVM{
			resID: {
				ID:    resID,
				State: "registered",
				RunnerVMInput: store.RunnerVMInput{
					Repository:    "bsikar/ra8-firmware",
					WorkflowRunID: runID,
					WorkflowRef:   allowedRef,
					CommitSHA:     sha,
				},
			},
		},
	}
	srv, hs, aud := newTestHILServer(t, stubHILAuthorizer{allowRead: true, allowSubmit: true}, lookup, key, []string{allowedRef})
	validTok, err := hilstore.SignUploadToken(key, hilstore.UploadTokenClaims{
		Version:       1,
		ReservationID: resID,
		Repository:    "bsikar/ra8-firmware",
		WorkflowRunID: runID,
		CommitSHA:     sha,
		ExpiresAt:     time.Now().UTC().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	path := "/v1/hil-artifacts/bsikar/ra8-firmware/ek-ra8d2/554433/" + sha + "/hil-manifest.json"
	manifest := []byte(`{"schema_version":1,"cases":[]}`)
	msum := sha256.Sum256(manifest)
	mdigest := hex.EncodeToString(msum[:])

	// Missing token -> 401 and audited as unverified-hil-uploader.
	noTok := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(manifest))
	noTokRec := httptest.NewRecorder()
	srv.HILUploadHandler().ServeHTTP(noTokRec, noTok)
	if noTokRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", noTokRec.Code)
	}
	if len(aud.events) == 0 || aud.events[len(aud.events)-1].actor != "unverified-hil-uploader" {
		t.Fatalf("unexpected audit actor for missing token: %+v", aud.events)
	}

	// Control-plane & GET routes must NOT be exposed on upload handler.
	for _, probe := range []struct {
		method string
		target string
		codes  []int
	}{
		{http.MethodGet, path, []int{http.StatusMethodNotAllowed, http.StatusNotFound}},
		{http.MethodGet, "/v1/boards/ek-ra8d2", []int{http.StatusNotFound}},
		{http.MethodGet, "/health/ready", []int{http.StatusNotFound}},
		{http.MethodGet, "/health/live", []int{http.StatusOK}},
	} {
		r := httptest.NewRequest(probe.method, probe.target, nil)
		w := httptest.NewRecorder()
		srv.HILUploadHandler().ServeHTTP(w, r)
		if !slices.Contains(probe.codes, w.Code) {
			t.Fatalf("%s %s on upload handler = %d, want one of %v", probe.method, probe.target, w.Code, probe.codes)
		}
	}

	// Wrong run ID -> 403.
	wrongRun := httptest.NewRequest(http.MethodPut, "/v1/hil-artifacts/bsikar/ra8-firmware/ek-ra8d2/999999/"+sha+"/a.elf", strings.NewReader("x"))
	wrongRun.Header.Set("Authorization", "Bearer "+validTok)
	wrongRunRec := httptest.NewRecorder()
	srv.HILUploadHandler().ServeHTTP(wrongRunRec, wrongRun)
	if wrongRunRec.Code != http.StatusForbidden {
		t.Fatalf("wrong run ID status = %d, want 403", wrongRunRec.Code)
	}

	// PR workflow_ref on live VM -> 403.
	prVM := lookup.vms[resID]
	prVM.WorkflowRef = "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/42/merge"
	lookup.vms[resID] = prVM
	prReq := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(manifest))
	prReq.Header.Set("Authorization", "Bearer "+validTok)
	prRec := httptest.NewRecorder()
	srv.HILUploadHandler().ServeHTTP(prRec, prReq)
	if prRec.Code != http.StatusForbidden {
		t.Fatalf("PR workflow_ref upload status = %d, want 403", prRec.Code)
	}

	// Released VM -> 403.
	relVM := lookup.vms[resID]
	relVM.WorkflowRef = allowedRef
	relVM.State = "released"
	lookup.vms[resID] = relVM
	relReq := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(manifest))
	relReq.Header.Set("Authorization", "Bearer "+validTok)
	relRec := httptest.NewRecorder()
	srv.HILUploadHandler().ServeHTTP(relRec, relReq)
	if relRec.Code != http.StatusForbidden {
		t.Fatalf("released VM upload status = %d, want 403", relRec.Code)
	}

	// Active main VM -> 201 Created and readable on mTLS handler!
	okVM := relVM
	okVM.State = "registered"
	lookup.vms[resID] = okVM
	okReq := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(manifest))
	okReq.Header.Set("Authorization", "Bearer "+validTok)
	okReq.Header.Set("X-Artifact-SHA256", mdigest)
	okRec := httptest.NewRecorder()
	srv.HILUploadHandler().ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusCreated {
		t.Fatalf("valid upload status = %d, want 201 (%s)", okRec.Code, okRec.Body.String())
	}

	getReq := httptest.NewRequest(http.MethodGet, path, nil)
	getRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || getRec.Header().Get("Content-Type") != "application/json" || !bytes.Equal(getRec.Body.Bytes(), manifest) {
		t.Fatalf("mTLS read after token upload failed: code=%d ct=%s body=%q", getRec.Code, getRec.Header().Get("Content-Type"), getRec.Body.String())
	}

	// Clean open file check.
	_ = hs
}
