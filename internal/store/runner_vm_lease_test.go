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

	"benchci/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestReserveRunnerVMUnclaimedLease(t *testing.T) {
	dsn := os.Getenv("BENCHCI_TEST_PG_DSN")
	if dsn == "" {
		dsn = os.Getenv("RA8CI_TEST_PG_DSN")
	}
	if dsn == "" {
		t.Skip("BENCHCI_TEST_PG_DSN and RA8CI_TEST_PG_DSN are unset")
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
	schema := "benchci_lease_" + strings.ReplaceAll(id, "-", "")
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
		VMID: 9020, Node: "test-node", Pool: "test-pool", Storage: "test-storage",
		Name: "ra8-lab-test", TemplateVMID: 9001, TemplateName: "ra8-lab-template",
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
	in.JobID, in.VMID = "maximum", 9022
	last, created, err := st.ReserveRunnerVM(ctx, "test", in, MaxUnclaimedLease)
	if err != nil || !created || last.UnclaimedDeadline.Sub(last.CreatedAt) != MaxUnclaimedLease {
		t.Fatalf("maximum reservation: created=%t lease=%s err=%v", created, last.UnclaimedDeadline.Sub(last.CreatedAt), err)
	}
	in.JobID, in.VMID = "out-of-bounds", 9023
	for _, invalid := range []time.Duration{MinUnclaimedLease - time.Microsecond, MaxUnclaimedLease + time.Microsecond} {
		if _, _, err := st.ReserveRunnerVM(ctx, "test", in, invalid); !errors.Is(err, ErrInvalid) {
			t.Errorf("lease %s: want ErrInvalid, got %v", invalid, err)
		}
	}
}
