// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/hilstore"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestHILArtifactUploadFailsClosedWhenAllowedRefsEmpty(t *testing.T) {
	key := bytes.Repeat([]byte{0x7b}, 32)
	sha := strings.Repeat("ab", 20)
	resID := "01a2530f-dc99-7943-9382-53475b504a33"
	runID := int64(778899)

	lookup := &stubRunnerVMLookup{
		vms: map[string]store.RunnerVM{
			resID: {
				ID:    resID,
				State: "registered",
				RunnerVMInput: store.RunnerVMInput{
					Repository:    "bsikar/ra8-firmware",
					WorkflowRunID: runID,
					WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main",
					CommitSHA:     sha,
				},
			},
		},
	}
	srv, _, _ := newTestHILServer(t, stubHILAuthorizer{allowRead: true, allowSubmit: true}, lookup, key, nil)
	tok, err := hilstore.SignUploadToken(key, hilstore.UploadTokenClaims{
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

	payload := []byte(`{"ok":true}`)
	sum := sha256.Sum256(payload)
	req := httptest.NewRequest(http.MethodPut, "/v1/hil-artifacts/bsikar/ra8-firmware/ek-ra8d2/778899/"+sha+"/manifest.json", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Artifact-SHA256", hex.EncodeToString(sum[:]))
	rec := httptest.NewRecorder()
	srv.HILUploadHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("upload with empty hilUploadAllowedRefs status = %d, want 403 (fail-closed)", rec.Code)
	}
}
