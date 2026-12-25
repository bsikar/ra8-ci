// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLookupAppRoleSecretIDStatusTransmitsIntactJSONBody guards against
// clearing the request body slice before client.Do reads bytes.NewReader(body).
func TestLookupAppRoleSecretIDStatusTransmitsIntactJSONBody(t *testing.T) {
	const (
		secretVal   = "s.INTACT_SECRET_ID_PAYLOAD_987654321"
		accessorVal = "acc-intact-accessor-987654321"
		tokenVal    = "hvs.INTACT_TOKEN_PAYLOAD_987654321"
		roleName    = "ra8-ci-controller"
	)
	fixedNow := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	var secretCalls, accessorCalls atomic.Int32
	srv, caFile := newTestTLSOpenBaoServer(t, func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}
		var body map[string]string
		if err := json.Unmarshal(raw, &body); err != nil {
			http.Error(w, "invalid json body (possibly zeroed)", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/v1/auth/approle/role/" + roleName + "/secret-id/lookup":
			if body["secret_id"] != secretVal {
				http.Error(w, "missing or corrupted secret_id", http.StatusBadRequest)
				return
			}
			secretCalls.Add(1)
		case "/v1/auth/approle/role/" + roleName + "/secret-id-accessor/lookup":
			if body["secret_id_accessor"] != accessorVal {
				http.Error(w, "missing or corrupted secret_id_accessor", http.StatusBadRequest)
				return
			}
			accessorCalls.Add(1)
		default:
			http.Error(w, "unexpected path", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"secret_id_accessor":"` + accessorVal +
			`","secret_id_ttl":2592000,"expiration_time":"` +
			fixedNow.Add(15*24*time.Hour).Format(time.RFC3339) + `"}}`))
	})

	secretFile := writePrivateFile(t, "secret_id", secretVal+"\n")
	accessorFile := writePrivateFile(t, "accessor", accessorVal+"\n")
	tokenFile := writePrivateFile(t, "token", tokenVal+"\n")

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			st, err := LookupAppRoleSecretIDStatus(context.Background(), AppRoleSecretIDTTLConfig{
				Address:      srv.URL,
				AuthMount:    "auth/approle",
				RoleName:     roleName,
				CAFile:       caFile,
				TokenFile:    tokenFile,
				SecretIDFile: secretFile,
				Now:          func() time.Time { return fixedNow },
			})
			if err != nil {
				errCh <- err
				return
			}
			if st.State != AppRoleSecretIDFresh {
				errCh <- context.DeadlineExceeded
			}
		}()
		go func() {
			defer wg.Done()
			st, err := LookupAppRoleSecretIDStatus(context.Background(), AppRoleSecretIDTTLConfig{
				Address:              srv.URL,
				AuthMount:            "auth/approle",
				RoleName:             roleName,
				CAFile:               caFile,
				TokenFile:            tokenFile,
				SecretIDAccessorFile: accessorFile,
				Now:                  func() time.Time { return fixedNow },
			})
			if err != nil {
				errCh <- err
				return
			}
			if st.State != AppRoleSecretIDFresh {
				errCh <- context.DeadlineExceeded
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent LookupAppRoleSecretIDStatus failed: %v", err)
	}
	if secretCalls.Load() != 4 || accessorCalls.Load() != 4 {
		t.Fatalf("expected 4 secret and 4 accessor calls, got %d and %d", secretCalls.Load(), accessorCalls.Load())
	}

	// Verify nil and repeated Clear() are safe.
	var nilTok *AppRoleToken
	nilTok.Clear()
	tok := &AppRoleToken{value: []byte(tokenVal), client: &http.Client{}}
	tok.Clear()
	tok.Clear()
}
