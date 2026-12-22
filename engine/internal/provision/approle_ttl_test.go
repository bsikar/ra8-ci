// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestTLSOpenBaoServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ra8-ci-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
	tlsCert, err := tls.X509KeyPair(leafPEM, leafKeyPEM)
	if err != nil {
		t.Fatalf("load TLS key pair: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	return srv, caFile
}

func writePrivateFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return p
}

func TestLookupAppRoleSecretIDStatusStatesAndRedaction(t *testing.T) {
	const (
		secretSentinel = "s.SUPER_SECRET_VALUE_MUST_NOT_LEAK_12345"
		tokenSentinel  = "hvs.TEST_TOKEN_VALUE_0123456789"
		accessorVal    = "acc-0123456789"
		roleName       = "ra8-ci-controller"
	)
	fixedNow := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name         string
		statusCode   int
		body         string
		useAccessor  bool
		wantPath     string
		wantState    string
		wantWarning  bool
		wantNonExp   bool
		wantErr      bool
		wantEventLog string
	}{
		{
			name:         "fresh_ttl",
			statusCode:   http.StatusOK,
			body:         `{"data":{"secret_id_accessor":"` + accessorVal + `","secret_id_ttl":2592000,"expiration_time":"` + fixedNow.Add(20*24*time.Hour).Format(time.RFC3339) + `"}}`,
			wantPath:     "/v1/auth/approle/role/" + roleName + "/secret-id/lookup",
			wantState:    AppRoleSecretIDFresh,
			wantWarning:  false,
			wantEventLog: "openbao_secret_id_ok",
		},
		{
			name:         "expiring_under_7d",
			statusCode:   http.StatusOK,
			body:         `{"data":{"secret_id_accessor":"` + accessorVal + `","secret_id_ttl":2592000,"expiration_time":"` + fixedNow.Add(48*time.Hour).Format(time.RFC3339) + `"}}`,
			wantPath:     "/v1/auth/approle/role/" + roleName + "/secret-id/lookup",
			wantState:    AppRoleSecretIDExpiring,
			wantWarning:  true,
			wantEventLog: "openbao_secret_id_expiring",
		},
		{
			name:         "expired_timestamp",
			statusCode:   http.StatusOK,
			body:         `{"data":{"secret_id_accessor":"` + accessorVal + `","secret_id_ttl":2592000,"expiration_time":"` + fixedNow.Add(-2*time.Hour).Format(time.RFC3339) + `"}}`,
			wantPath:     "/v1/auth/approle/role/" + roleName + "/secret-id/lookup",
			wantState:    AppRoleSecretIDExpired,
			wantWarning:  true,
			wantEventLog: "openbao_secret_id_expired",
		},
		{
			name:         "expired_http_404",
			statusCode:   http.StatusNotFound,
			body:         `{"errors":["` + secretSentinel + `"]}`,
			wantPath:     "/v1/auth/approle/role/" + roleName + "/secret-id/lookup",
			wantState:    AppRoleSecretIDExpired,
			wantWarning:  true,
			wantEventLog: "openbao_secret_id_expired",
		},
		{
			name:         "accessor_lookup_fresh",
			statusCode:   http.StatusOK,
			useAccessor:  true,
			body:         `{"data":{"secret_id_accessor":"` + accessorVal + `","secret_id_ttl":2592000,"expiration_time":"` + fixedNow.Add(14*24*time.Hour).Format(time.RFC3339) + `"}}`,
			wantPath:     "/v1/auth/approle/role/" + roleName + "/secret-id-accessor/lookup",
			wantState:    AppRoleSecretIDFresh,
			wantWarning:  false,
			wantEventLog: "openbao_secret_id_ok",
		},
		{
			name:         "non_expiring",
			statusCode:   http.StatusOK,
			body:         `{"data":{"secret_id_accessor":"` + accessorVal + `","secret_id_ttl":0,"expiration_time":""}}`,
			wantPath:     "/v1/auth/approle/role/" + roleName + "/secret-id/lookup",
			wantState:    AppRoleSecretIDFresh,
			wantWarning:  false,
			wantNonExp:   true,
			wantEventLog: "openbao_secret_id_ok",
		},
		{
			name:       "http_403_redacts_secret",
			statusCode: http.StatusForbidden,
			body:       `{"errors":["denied ` + secretSentinel + `"]}`,
			wantPath:   "/v1/auth/approle/role/" + roleName + "/secret-id/lookup",
			wantErr:    true,
		},
		{
			name:       "malformed_json_redacts_secret",
			statusCode: http.StatusOK,
			body:       `not-json ` + secretSentinel,
			wantPath:   "/v1/auth/approle/role/" + roleName + "/secret-id/lookup",
			wantErr:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath, gotToken string
			var gotBody map[string]string
			srv, caFile := newTestTLSOpenBaoServer(t, func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				gotToken = r.Header.Get("X-Vault-Token")
				_ = json.NewDecoder(r.Body).Decode(&gotBody)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.statusCode)
				_, _ = w.Write([]byte(tc.body))
			})
			cfg := AppRoleSecretIDTTLConfig{
				Address:   srv.URL,
				AuthMount: "auth/approle",
				RoleName:  roleName,
				TokenFile: writePrivateFile(t, "token", tokenSentinel),
				CAFile:    caFile,
				Now:       func() time.Time { return fixedNow },
			}
			if tc.useAccessor {
				cfg.SecretIDAccessorFile = writePrivateFile(t, "accessor", accessorVal)
			} else {
				cfg.SecretIDFile = writePrivateFile(t, "secret_id", secretSentinel)
			}

			status, err := LookupAppRoleSecretIDStatus(context.Background(), cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (status=%+v)", status)
				}
				if strings.Contains(err.Error(), secretSentinel) || strings.Contains(err.Error(), tokenSentinel) {
					t.Fatalf("error leaked secret material: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotPath != tc.wantPath {
				t.Fatalf("path = %q, want %q", gotPath, tc.wantPath)
			}
			if gotToken != tokenSentinel {
				t.Fatalf("X-Vault-Token mismatch")
			}
			if tc.useAccessor && gotBody["secret_id"] != "" {
				t.Fatalf("accessor lookup must not send secret_id")
			}
			if status.State != tc.wantState {
				t.Fatalf("state = %q, want %q", status.State, tc.wantState)
			}
			if status.Warning() != tc.wantWarning {
				t.Fatalf("Warning() = %v, want %v", status.Warning(), tc.wantWarning)
			}
			if status.NonExpiring != tc.wantNonExp {
				t.Fatalf("NonExpiring = %v, want %v", status.NonExpiring, tc.wantNonExp)
			}
			if tc.statusCode == http.StatusNotFound && status.HTTPStatus != http.StatusNotFound {
				t.Fatalf("HTTPStatus = %d, want 404", status.HTTPStatus)
			}
			fields := status.LogFields()
			if fields["event"] != tc.wantEventLog {
				t.Fatalf("log event = %v, want %q", fields["event"], tc.wantEventLog)
			}
			rawJSON, _ := json.Marshal(status)
			rawFields, _ := json.Marshal(fields)
			for _, haystack := range []string{status.String(), string(rawJSON), string(rawFields)} {
				if strings.Contains(haystack, secretSentinel) || strings.Contains(haystack, tokenSentinel) {
					t.Fatalf("output leaked secret material: %s", haystack)
				}
			}
		})
	}
}

func TestLookupAppRoleSecretIDStatusRejectsBadInputs(t *testing.T) {
	caFile := writePrivateFile(t, "ca.pem", "unused")
	secFile := writePrivateFile(t, "secret_id", "s.VALID_SECRET_ID_1234567890")
	tokFile := writePrivateFile(t, "token", "hvs.TEST_TOKEN_VALUE_0123456789")
	badCases := []AppRoleSecretIDTTLConfig{
		{Address: "http://127.0.0.1:8200", AuthMount: "auth/approle", RoleName: "r", SecretIDFile: secFile, TokenFile: tokFile, CAFile: caFile},
		{Address: "https://vault.example.ts.net:8200", AuthMount: "auth/approle", RoleName: "r", SecretIDFile: secFile, TokenFile: tokFile, CAFile: caFile},
		{Address: "https://127.0.0.1:8200", AuthMount: "auth/approle", RoleName: "..", SecretIDFile: secFile, TokenFile: tokFile, CAFile: caFile},
		{Address: "https://127.0.0.1:8200", AuthMount: "auth/approle", RoleName: "r", TokenFile: tokFile, CAFile: caFile},
	}
	for i, cfg := range badCases {
		if _, err := LookupAppRoleSecretIDStatus(context.Background(), cfg); err == nil {
			t.Fatalf("case %d: expected validation error, got nil", i)
		}
	}
}
