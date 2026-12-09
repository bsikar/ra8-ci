//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReserveRunnerVMUnclaimedLease(t *testing.T) {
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
	schema := "ra8_ci_lease_" + strings.ReplaceAll(id, "-", "")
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
		ScaleSetID: 1, JobID: "minimum", RunnerRequestID: 1, WorkflowRunID: 1, WorkflowAttempt: 1,
		Repository: "example/ci", WorkflowRef: "refs/heads/main", CommitSHA: strings.Repeat("a", 40),
		Provider: "proxmox", InstanceID: "9020", Location: "test-node", Scope: "test-pool", Storage: "test-storage",
		Name: "ra8-lab-test", TemplateID: "9001", TemplateName: "ra8-lab-template",
		TemplateDigest: strings.Repeat("b", 40),
	}
	first, created, err := st.ReserveRunnerVM(ctx, "test", in, MinUnclaimedLease)
	if err != nil || !created || first.UnclaimedDeadline.Sub(first.CreatedAt) != MinUnclaimedLease {
		t.Fatalf("minimum reservation: created=%t lease=%s err=%v", created, first.UnclaimedDeadline.Sub(first.CreatedAt), err)
	}
	replayed, created, err := st.ReserveRunnerVM(ctx, "test", in, MaxUnclaimedLease)
	if err != nil || created || replayed.ID != first.ID || !replayed.UnclaimedDeadline.Equal(first.UnclaimedDeadline) {
		t.Fatalf("replay did not retain the original reservation: created=%t err=%v", created, err)
	}
	in.JobID, in.InstanceID = "maximum", "9022"
	last, created, err := st.ReserveRunnerVM(ctx, "test", in, MaxUnclaimedLease)
	if err != nil || !created || last.UnclaimedDeadline.Sub(last.CreatedAt) != MaxUnclaimedLease {
		t.Fatalf("maximum reservation: created=%t lease=%s err=%v", created, last.UnclaimedDeadline.Sub(last.CreatedAt), err)
	}
	in.JobID, in.InstanceID = "out-of-bounds", "9023"
	for _, invalid := range []time.Duration{MinUnclaimedLease - time.Microsecond, MaxUnclaimedLease + time.Microsecond} {
		if _, _, err := st.ReserveRunnerVM(ctx, "test", in, invalid); !errors.Is(err, ErrInvalid) {
			t.Errorf("lease %s: want ErrInvalid, got %v", invalid, err)
		}
	}

	// Opaque non-numeric cloud-style identifiers are valid too.
	in.JobID = "opaque-cloud-id"
	in.Provider = "aws"
	in.Location = "us-east-1a"
	in.Scope = "subnet-012345"
	in.Storage = "gp3"
	in.InstanceID = "i-0abc1234"
	in.TemplateID = "ami-012345"
	in.Name = "ci-worker-01"
	in.TemplateName = "ci-template-01"
	cloudVM, created, err := st.ReserveRunnerVM(ctx, "test", in, MinUnclaimedLease)
	if err != nil || !created || cloudVM.Provider != "aws" || cloudVM.InstanceID != "i-0abc1234" {
		t.Fatalf("opaque instance reservation: created=%t vm=%+v err=%v", created, cloudVM, err)
	}
	active, err := st.ListActiveRunnerInstances(ctx, "aws", "us-east-1a")
	if err != nil || len(active) != 1 || active[0] != "i-0abc1234" {
		t.Fatalf("ListActiveRunnerInstances(aws) = %v, %v", active, err)
	}
}

func TestExpireUnclaimedRunnerVMMakesReservationImmediatelyReapable(t *testing.T) {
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
	schema := "ra8_ci_expire_" + strings.ReplaceAll(id, "-", "")
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE")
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
		ScaleSetID: 1, JobID: "cancel-expire", RunnerRequestID: 1, WorkflowRunID: 1, WorkflowAttempt: 1,
		Repository: "example/ci", WorkflowRef: "refs/heads/main", CommitSHA: strings.Repeat("a", 40),
		Provider: "proxmox", InstanceID: "9020", Location: "test-node", Scope: "test-pool", Storage: "test-storage",
		Name: "ra8-lab-test", TemplateID: "9001", TemplateName: "ra8-lab-template",
		TemplateDigest: strings.Repeat("b", 40),
	}
	vm, created, err := st.ReserveRunnerVM(ctx, "test", in, MaxUnclaimedLease)
	if err != nil || !created {
		t.Fatalf("ReserveRunnerVM() = (%+v, %t, %v)", vm, created, err)
	}
	expiredVM, changed, err := st.ExpireUnclaimedRunnerVM(ctx, "test", vm.ID)
	if err != nil || !changed {
		t.Fatalf("ExpireUnclaimedRunnerVM() = (%+v, %t, %v), want changed=true", expiredVM, changed, err)
	}
	due, err := st.ListExpiredUnclaimedRunnerVMs(ctx, 1, time.Now().UTC(), 10)
	if err != nil || len(due) != 1 || due[0].ID != vm.ID {
		t.Fatalf("ListExpiredUnclaimedRunnerVMs() = (%+v, %v), want [%s]", due, err, vm.ID)
	}
	if _, err := st.MarkRunnerVMClaimed(ctx, "test", vm.ID); err != nil {
		t.Fatalf("MarkRunnerVMClaimed() error = %v", err)
	}
	_, changed, err = st.ExpireUnclaimedRunnerVM(ctx, "test", vm.ID)
	if err != nil || changed {
		t.Fatalf("claimed ExpireUnclaimedRunnerVM() = (%t, %v), want (false, nil)", changed, err)
	}
}
