//go:build integration

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/protocol"
	"github.com/bsikar/ra8ci/internal/store"
	"github.com/bsikar/ra8ci/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openRoleExclusivityServer(t *testing.T) (*Server, *pgxpool.Pool, *catalog.Catalog) {
	t.Helper()
	dsn := os.Getenv("RA8CI_TEST_PG_DSN")
	if dsn == "" {
		t.Fatal("RA8CI_TEST_PG_DSN is required for integration tests")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil || config.ConnConfig.Host != "127.0.0.1" || config.ConnConfig.Database != "ra8ci_test" {
		t.Fatal("RA8CI_TEST_PG_DSN must identify disposable loopback ra8ci_test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := migrations.Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	grantRuntimeRole(t, pool)

	runtimeURL, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	runtimeURL.User = url.UserPassword("ra8ci_server_runtime_test", "ra8ci_server_runtime_test_only")
	st, err := store.Open(ctx, runtimeURL.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewWithOptions(st, cat, nil, agentTrustedCommit)
	if err != nil {
		t.Fatal(err)
	}
	return srv, pool, cat
}

func tlsRequest(method, path string, body []byte, cert *x509.Certificate, key string) *http.Request {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if cert != nil {
		req.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
			VerifiedChains:   [][]*x509.Certificate{{cert}},
		}
	}
	if len(body) > 0 || method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	return req
}

func verifyAuditDenial(t *testing.T, pool *pgxpool.Pool, fingerprint, action, target string, certDER []byte) {
	t.Helper()
	actor := "certificate-sha256:" + fingerprint
	var dbActor, dbAction, dbTarget, dbOutcome, dbReason string
	err := pool.QueryRow(context.Background(), `SELECT actor_id, action, target_id, outcome, reason::text
		FROM audit WHERE actor_id = $1 AND action = $2
		ORDER BY happened_at DESC LIMIT 1`, actor, action).Scan(
		&dbActor, &dbAction, &dbTarget, &dbOutcome, &dbReason)
	if err != nil {
		t.Fatalf("lookup audit entry for %s (%s): %v", action, actor, err)
	}
	if dbOutcome != "denied" || dbTarget != target {
		t.Fatalf("unexpected audit entry: actor=%s action=%s target=%s outcome=%s",
			dbActor, dbAction, dbTarget, dbOutcome)
	}
	combined := dbActor + dbAction + dbTarget + dbOutcome + dbReason
	for _, forbidden := range []string{
		string(certDER),
		hex.EncodeToString(certDER),
		"BEGIN CERTIFICATE",
		"PRIVATE KEY",
		"Bearer",
		"token",
	} {
		if forbidden != "" && strings.Contains(combined, forbidden) {
			t.Fatalf("audit entry leaks secret or cert bytes: contains %q in %s", forbidden, combined)
		}
	}
}

func createSubmitterRun(t *testing.T, pool *pgxpool.Pool, srv *Server, cat *catalog.Catalog, repo string) string {
	t.Helper()
	ctx := context.Background()
	submitterCert := testClientCertificate(t)
	sum := sha256.Sum256(submitterCert.Raw)
	pID := "sub-" + mustAgentID(t)
	_, err := pool.Exec(ctx, `INSERT INTO api_principals (cert_sha256, principal_id, kind, expires_at)
		VALUES ($1, $2, 'human', clock_timestamp() + interval '1 hour')`,
		hex.EncodeToString(sum[:]), pID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO api_grants (principal_id, repository, role) VALUES ($1, $2, 'submitter')`, pID, repo); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{
		"trigger": "manual",
		"source": map[string]any{
			"repo": repo, "branch": "test",
			"commit": strings.Repeat("a", 40), "snapshot_sha256": strings.Repeat("b", 64),
		},
		"catalog_digest": cat.Digest(),
		"tasks":          []map[string]any{{"key": "c", "name": "format-check", "args": []string{}, "depends_on_keys": []string{}}},
	})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, tlsRequest(http.MethodPost, "/v1/runs", payload, submitterCert, mustAgentID(t)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create submitter run: status=%d %s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	return strings.TrimPrefix(loc, "/v1/runs/")
}

func registerAgentPrincipal(t *testing.T, pool *pgxpool.Pool, cert *x509.Certificate, repo string) string {
	t.Helper()
	ctx := context.Background()
	sum := sha256.Sum256(cert.Raw)
	pID := "agent-" + mustAgentID(t)
	_, err := pool.Exec(ctx, `INSERT INTO api_principals (cert_sha256, principal_id, kind, expires_at)
		VALUES ($1, $2, 'agent', clock_timestamp() + interval '1 hour')`,
		hex.EncodeToString(sum[:]), pID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO api_grants (principal_id, repository, role) VALUES ($1, $2, 'agent_executor')`, pID, repo); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, principal_id, host_class, version, capabilities, capacity, state)
		VALUES ($1, $2, 'linux-vm', 'test', '{"os":"linux"}'::jsonb, 1, 'healthy')`,
		mustAgentID(t), pID); err != nil {
		t.Fatal(err)
	}
	return pID
}

func TestRoleExclusivityAgentCertificateRefusedOnReadAndSubmitEndpoints(t *testing.T) {
	srv, pool, cat := openRoleExclusivityServer(t)
	repo := "fixture-owner/ra8ci-role-test-" + mustAgentID(t)
	runID := createSubmitterRun(t, pool, srv, cat, repo)

	agentCert := testClientCertificate(t)
	sum := sha256.Sum256(agentCert.Raw)
	agentFingerprint := hex.EncodeToString(sum[:])
	registerAgentPrincipal(t, pool, agentCert, repo)

	readRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(readRec, tlsRequest(http.MethodGet, "/v1/runs/"+runID, nil, agentCert, ""))
	if readRec.Code != http.StatusNotFound {
		t.Fatalf("agent read status = %d, want 404", readRec.Code)
	}
	verifyAuditDenial(t, pool, agentFingerprint, "run.read", runID, agentCert.Raw)

	submitPayload, _ := json.Marshal(map[string]any{
		"trigger": "manual",
		"source": map[string]any{
			"repo": repo, "branch": "test",
			"commit": strings.Repeat("a", 40), "snapshot_sha256": strings.Repeat("b", 64),
		},
		"catalog_digest": cat.Digest(),
		"tasks":          []map[string]any{{"key": "c", "name": "format-check", "args": []string{}, "depends_on_keys": []string{}}},
	})
	submitRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(submitRec, tlsRequest(http.MethodPost, "/v1/runs", submitPayload, agentCert, mustAgentID(t)))
	if submitRec.Code != http.StatusNotFound {
		t.Fatalf("agent submit status = %d, want 404", submitRec.Code)
	}
	verifyAuditDenial(t, pool, agentFingerprint, "run.create", repo, agentCert.Raw)
}

func TestRoleExclusivityClientCertificateRefusedOnAgentClaim(t *testing.T) {
	srv, pool, _ := openRoleExclusivityServer(t)
	repo := "fixture-owner/ra8ci-role-test-" + mustAgentID(t)
	clientCert := testClientCertificate(t)
	sum := sha256.Sum256(clientCert.Raw)
	clientFingerprint := hex.EncodeToString(sum[:])
	pID := "client-" + mustAgentID(t)

	ctx := context.Background()
	_, err := pool.Exec(ctx, `INSERT INTO api_principals (cert_sha256, principal_id, kind, expires_at)
		VALUES ($1, $2, 'human', clock_timestamp() + interval '1 hour')`, clientFingerprint, pID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO api_grants (principal_id, repository, role) VALUES ($1, $2, 'submitter')`, pID, repo); err != nil {
		t.Fatal(err)
	}

	claimPayload, _ := json.Marshal(protocol.ClaimRequest{
		SchemaVersion: protocol.Version,
		HostFacts: protocol.HostFacts{
			Cores:        4,
			RAMBytes:     8 << 30,
			RAMFreeBytes: 4 << 30,
			Load1:        0.5,
			LoadKind:     "linux_load1",
			OS:           "linux",
			Arch:         "amd64",
			CapturedAt:   time.Now().UTC(),
		},
		PollWaitMS: 0,
	})
	claimRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(claimRec, tlsRequest(http.MethodPost, "/v1/agents/me/claim", claimPayload, clientCert, ""))
	if claimRec.Code != http.StatusNotFound {
		t.Fatalf("client claim status = %d, want 404", claimRec.Code)
	}
	verifyAuditDenial(t, pool, clientFingerprint, "agent.claim", "agent", clientCert.Raw)
}
