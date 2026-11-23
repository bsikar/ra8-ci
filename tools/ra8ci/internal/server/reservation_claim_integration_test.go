//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/protocol"
	"github.com/bsikar/ra8ci/internal/store"
	"github.com/bsikar/ra8ci/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

type reservationServerFixture struct {
	plane      http.Handler
	st         *store.Store
	pool       *pgxpool.Pool
	cat        *catalog.Catalog
	repository string
	commit     string
	facts      protocol.HostFacts
}

func newReservationServerFixture(t *testing.T) reservationServerFixture {
	t.Helper()
	dsn := os.Getenv("RA8CI_TEST_PG_DSN")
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
	commit := strings.Repeat("a", 40)
	api, err := NewWithOptions(st, cat, nil, commit)
	if err != nil {
		t.Fatal(err)
	}
	return reservationServerFixture{
		plane:      api.Handler(),
		st:         st,
		pool:       pool,
		cat:        cat,
		repository: "fixture-owner/ra8ci-server-resv-" + mustAgentID(t),
		commit:     commit,
		facts: protocol.HostFacts{
			Cores: 4, RAMBytes: 8 << 30, RAMFreeBytes: 4 << 30,
			Load1: 0.5, LoadKind: "linux_load1", OS: "linux", Arch: "amd64",
			CapturedAt: time.Now().UTC(),
		},
	}
}

func (f reservationServerFixture) enrollCert(t *testing.T, enrollmentReservationID string) *x509.Certificate {
	t.Helper()
	ctx := context.Background()
	cert := testClientCertificate(t)
	sum := sha256.Sum256(cert.Raw)
	principal := "resv-agent-" + mustAgentID(t)
	if _, err := f.pool.Exec(ctx, `INSERT INTO api_principals
		(cert_sha256,principal_id,kind,expires_at)
		VALUES ($1,$2,'agent',clock_timestamp()+interval '1 hour')`,
		hex.EncodeToString(sum[:]), principal); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO api_grants(principal_id,repository,role)
		VALUES ($1,$2,'agent_executor')`, principal, f.repository); err != nil {
		t.Fatal(err)
	}
	var resv any
	if enrollmentReservationID != "" {
		resv = enrollmentReservationID
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO agents(id,principal_id,host_class,version,
		capabilities,capacity,state,enrollment_reservation_id)
		VALUES ($1,$2,'linux-vm','test','{"os":"linux"}'::jsonb,1,'healthy',$3)`,
		mustAgentID(t), principal, resv); err != nil {
		t.Fatal(err)
	}
	return cert
}

func (f reservationServerFixture) reserveGuest(t *testing.T) store.RunnerVM {
	t.Helper()
	raw := strings.ReplaceAll(mustAgentID(t), "-", "")
	n, err := strconv.ParseInt(raw[len(raw)-8:], 16, 64)
	if err != nil {
		t.Fatal(err)
	}
	vmid := int(9010 + n%1000000)
	vm, created, err := f.st.ReserveRunnerVM(context.Background(), "scaler", store.RunnerVMInput{
		ScaleSetID: 1000 + n%1000000, JobID: mustAgentID(t), RunnerRequestID: n + 1,
		WorkflowRunID: n + 2, WorkflowAttempt: 1, Repository: f.repository,
		WorkflowRef: f.repository + "/.github/workflows/ci.yml@refs/heads/main",
		CommitSHA:   f.commit, VMID: vmid, Node: "pve", Pool: "ra8-tf-lab",
		Storage: "ra8-tf-lab", Name: "ra8-lab-" + raw[:12], TemplateVMID: 9001,
		TemplateName: "ra8-lab-template", TemplateDigest: strings.Repeat("b", 40),
	}, time.Now().UTC().Add(store.DefaultUnclaimedLease))
	if err != nil || !created {
		t.Fatalf("ReserveRunnerVM: created=%v err=%v", created, err)
	}
	return vm
}

func (f reservationServerFixture) claimAs(t *testing.T, cert *x509.Certificate, reservationID string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(protocol.ClaimRequest{
		SchemaVersion: protocol.Version,
		HostFacts:     f.facts,
		PollWaitMS:    0,
		ReservationID: reservationID,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/me/claim", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
		VerifiedChains:   [][]*x509.Certificate{{cert}},
	}
	rec := httptest.NewRecorder()
	f.plane.ServeHTTP(rec, req)
	return rec
}

func TestIntegrationServerReservationClaimEnforcesExactBinding(t *testing.T) {
	f := newReservationServerFixture(t)
	ctx := context.Background()
	vmBound := f.reserveGuest(t)
	vmIdle := f.reserveGuest(t)

	if _, err := f.st.CreateRun(ctx, store.CreateRunInput{
		Trigger: "integration", ActorID: "integration-submitter",
		Repository: f.repository, Branch: "test", CommitSHA: f.commit,
		SnapshotSHA256: strings.Repeat("b", 64), CatalogSHA256: f.cat.Digest(),
		Tasks: []store.TaskInput{{
			Key: "bound", Name: "ascii", Arguments: json.RawMessage(`{"argv":[]}`),
			Tier: "required", Scope: "safe-local-read-only", HostClass: "safe-local-read-only",
			DeadlineSeconds: 1800, ReservationID: vmBound.ID,
		}},
	}); err != nil {
		t.Fatal(err)
	}

	poller := f.enrollCert(t, "")
	if rec := f.claimAs(t, poller, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("unbound poller got %d (%s); want 204", rec.Code, rec.Body.String())
	}

	idleGuest := f.enrollCert(t, vmIdle.ID)
	if rec := f.claimAs(t, idleGuest, vmIdle.ID); rec.Code != http.StatusNoContent {
		t.Fatalf("idle reservation claim got %d (%s); want 204", rec.Code, rec.Body.String())
	}
	if rec := f.claimAs(t, idleGuest, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unbound claim by reservation guest got %d (%s); want 404 denied", rec.Code, rec.Body.String())
	}
	if rec := f.claimAs(t, idleGuest, vmBound.ID); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-reservation claim got %d (%s); want 404 denied", rec.Code, rec.Body.String())
	}
	if rec := f.claimAs(t, poller, mustAgentID(t)); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown reservation claim got %d (%s); want 404 denied", rec.Code, rec.Body.String())
	}

	boundGuest := f.enrollCert(t, vmBound.ID)
	rec := f.claimAs(t, boundGuest, vmBound.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("matching reservation claim got %d: %s", rec.Code, rec.Body.String())
	}
	var grant protocol.Assignment
	if err := protocol.DecodeStrict(bytes.NewReader(rec.Body.Bytes()), &grant); err != nil || grant.Validate() != nil {
		t.Fatalf("decode bound grant: %v (%s)", err, rec.Body.String())
	}
	if grant.ReservationID != vmBound.ID {
		t.Fatalf("grant reservation_id = %q, want %q", grant.ReservationID, vmBound.ID)
	}
}
