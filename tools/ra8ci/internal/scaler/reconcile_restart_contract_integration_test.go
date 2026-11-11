//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/github"
	"github.com/bsikar/ra8ci/internal/proxmox"
	"github.com/bsikar/ra8ci/internal/store"
	"github.com/bsikar/ra8ci/migrations"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openScalerIntegrationStore(t *testing.T) *store.Store {
	t.Helper()
	dsn := os.Getenv("RA8CI_TEST_PG_DSN")
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || cfg.ConnConfig.Host != "127.0.0.1" || cfg.ConnConfig.Database != "ra8ci_test" {
		t.Fatal("RA8CI_TEST_PG_DSN must identify disposable loopback ra8ci_test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	owner, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrations.Apply(ctx, owner); err != nil {
		owner.Close()
		t.Fatal(err)
	}
	configureScalerRuntimeRole(t, ctx, owner)
	runtimeURL, err := url.Parse(dsn)
	if err != nil {
		owner.Close()
		t.Fatal(err)
	}
	runtimeURL.User = url.UserPassword("ra8ci_scaler_runtime_test", "ra8ci_scaler_runtime_test_only")
	st, err := store.Open(ctx, runtimeURL.String())
	if err != nil {
		owner.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close(); owner.Close() })
	return st
}

func configureScalerRuntimeRole(t *testing.T, ctx context.Context, owner *pgxpool.Pool) {
	t.Helper()
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(72628802)"); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `DO $$ BEGIN
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='ra8ci_scaler_runtime_test') THEN
			CREATE ROLE ra8ci_scaler_runtime_test LOGIN PASSWORD 'ra8ci_scaler_runtime_test_only';
		END IF;
	END $$`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `GRANT CONNECT ON DATABASE ra8ci_test TO ra8ci_scaler_runtime_test;
		GRANT USAGE ON SCHEMA public TO ra8ci_scaler_runtime_test;
		GRANT SELECT,INSERT,UPDATE ON ALL TABLES IN SCHEMA public TO ra8ci_scaler_runtime_test;
		REVOKE INSERT,UPDATE,DELETE,TRUNCATE ON api_principals,api_grants,agents,
			board_fixture_profiles,schema_migrations FROM ra8ci_scaler_runtime_test;
		REVOKE DELETE,TRUNCATE ON runner_vms,runner_vm_operations FROM ra8ci_scaler_runtime_test;
		REVOKE UPDATE ON audit,board_events,run_events,local_runs,local_run_steps,hil_observations FROM ra8ci_scaler_runtime_test`)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationRunnerVMRestartReconcilesPostgresLedger(t *testing.T) {
	st := openScalerIntegrationStore(t)
	templateHandler, _, fake, _, job := testHarness(t)
	scaleSetID := int(time.Now().UnixNano()%1_000_000_000) + 20_000
	cfg := templateHandler.config
	cfg.ScaleSetID = int64(scaleSetID)
	job.JobID = "job-restart-" + mustDistinctID(t, "")

	firstHandler, err := NewHandler(
		cfg, st, templateHandler.vms, templateHandler.metadata,
		templateHandler.bootstrap, templateHandler.runners, templateHandler.backup, templateHandler.admission,
	)
	if err != nil {
		t.Fatal(err)
	}
	fake.taskRunning = true
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	assigned := github.Message{ScaleSetID: scaleSetID, Assigned: []github.Job{assignedJob(job)}}
	if err := firstHandler.Process(ctx, assigned); !errors.Is(err, proxmox.ErrUnknownOutcome) {
		t.Fatalf("Process before clone acknowledgement = %v, want ErrUnknownOutcome", err)
	}
	vmBefore, err := st.GetRunnerVMByJob(ctx, int64(scaleSetID), job.JobID)
	if err != nil || !vmBefore.UnknownOutcome || vmBefore.State != "cloning" {
		t.Fatalf("Postgres VM before restart = %+v, err = %v", vmBefore, err)
	}

	fake.mu.Lock()
	fake.taskRunning = false
	fake.mu.Unlock()
	restarted, err := NewHandler(
		cfg, st, templateHandler.vms, templateHandler.metadata,
		templateHandler.bootstrap, templateHandler.runners, templateHandler.backup, templateHandler.admission,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Reconcile(ctx, github.Statistics{}); err != nil {
		t.Fatalf("startup Reconcile after restart = %v", err)
	}
	assertResolvedPostgresVM(t, ctx, st, fake, scaleSetID, job.JobID, vmBefore.CurrentOperationID)
}

func assertResolvedPostgresVM(t *testing.T, ctx context.Context, st *store.Store, fake *fakeProxmox, scaleSetID int, jobID, opID string) {
	t.Helper()
	vmAfter, err := st.GetRunnerVMByJob(ctx, int64(scaleSetID), jobID)
	if err != nil {
		t.Fatal(err)
	}
	if vmAfter.UnknownOutcome || vmAfter.State != "stopped" || vmAfter.CurrentOperationID != "" {
		t.Fatalf("Postgres VM after startup Reconcile = %+v", vmAfter)
	}
	opAfter, err := st.GetRunnerVMOperation(ctx, opID)
	if err != nil || opAfter.Status != "succeeded" {
		t.Fatalf("Postgres VM operation after startup Reconcile = %+v, err = %v", opAfter, err)
	}
	fake.mu.Lock()
	cloneCalls := fake.cloneCalls
	fake.mu.Unlock()
	if cloneCalls != 1 {
		t.Fatalf("cloneCalls = %d, want 1", cloneCalls)
	}
}
