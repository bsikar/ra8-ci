//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestGetRunnerVMOperationReadsStatus(t *testing.T) {
	dsn := os.Getenv("RA8_CI_TEST_PG_DSN")
	if dsn == "" {
		dsn = os.Getenv("RA8_CI_TEST_PG_DSN")
	}
	if dsn == "" {
		t.Skip("RA8_CI_TEST_PG_DSN and RA8_CI_TEST_PG_DSN are unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	schema := "ra8_ci_vmop_" + strings.ReplaceAll(id, "-", "")
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("remove test schema: %v", err)
		}
	}()
	config = config.Copy()
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	st := &Store{pool: pool}
	defer st.Close()
	if err := migrations.Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}

	in := RunnerVMInput{
		ScaleSetID: 1, JobID: "vm-op-status", RunnerRequestID: 1, WorkflowRunID: 1, WorkflowAttempt: 1,
		Repository: "example/ci", WorkflowRef: "refs/heads/main", CommitSHA: strings.Repeat("a", 40),
		Provider: "proxmox", InstanceID: "9020", Location: "test-node", Scope: "test-pool", Storage: "test-storage",
		Name: "ra8-lab-test", TemplateID: "9001", TemplateName: "ra8-lab-template",
		TemplateDigest: strings.Repeat("b", 40),
	}
	vm, created, err := st.ReserveRunnerVM(ctx, "test", in, minUnclaimedLease)
	if err != nil || !created {
		t.Fatalf("reserve VM: created=%t err=%v", created, err)
	}
	op, err := st.BeginRunnerVMOperation(ctx, "test", vm.ID, vm.Generation, "clone", RunnerVMSafetyEvidence{})
	if err != nil {
		t.Fatalf("begin VM operation: %v", err)
	}
	got, err := st.GetRunnerVMOperation(ctx, op.ID)
	if err != nil {
		t.Fatalf("GetRunnerVMOperation(%s): %v", op.ID, err)
	}
	if got.ID != op.ID || got.RunnerVMID != vm.ID || got.Kind != "clone" || got.Status != "unresolved" || got.Generation != op.Generation {
		t.Fatalf("unexpected operation: got %+v, want matching id=%s status=unresolved", got, op.ID)
	}
	replay, err := st.BeginRunnerVMOperation(ctx, "test", vm.ID, vm.Generation, "clone", RunnerVMSafetyEvidence{})
	if err != nil {
		t.Fatalf("replay BeginRunnerVMOperation: %v", err)
	}
	if !replay.PriorRequestIssued || replay.ID != op.ID || replay.Status != "unresolved" {
		t.Fatalf("unexpected replay operation: %+v", replay)
	}
}
