//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCloudConcurrencyAndSpendCapsIntegration(t *testing.T) {
	dsn := os.Getenv("RA8_CI_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("RA8_CI_TEST_PG_DSN is unset")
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
	schema := "ra8_ci_cloud_guard_" + strings.ReplaceAll(id, "-", "")
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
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

	makeAzureInput := func(jobID, location, instanceID, name string) RunnerVMInput {
		return RunnerVMInput{
			ScaleSetID: 1, JobID: jobID, RunnerRequestID: 1, WorkflowRunID: 10, WorkflowAttempt: 1,
			Repository: "bsikar/ra8-firmware", WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
			CommitSHA: strings.Repeat("a", 40), Provider: "azure", InstanceID: instanceID, Location: location,
			Scope: "sub-1", Storage: "ephemeral", Name: name, TemplateID: "img-1",
			TemplateName: "tpl-linux", TemplateDigest: strings.Repeat("b", 40),
		}
	}

	guard := CloudGuardrailOptions{MaxCloudVMs: 2, HourlyCostUSD: 0.50}
	vm1, created, err := st.ReserveRunnerVMWithGuardrails(ctx, "test", makeAzureInput("az-1", "centralus", "az-01", "ra8-az-01"), minUnclaimedLease, guard)
	if err != nil || !created || vm1.HourlyCostUSD != 0.50 {
		t.Fatalf("first azure reservation = (%+v, %v, %v)", vm1, created, err)
	}
	vm2, created, err := st.ReserveRunnerVMWithGuardrails(ctx, "test", makeAzureInput("az-2", "eastus2", "az-02", "ra8-az-02"), minUnclaimedLease, guard)
	if err != nil || !created {
		t.Fatalf("second azure reservation = (%+v, %v, %v)", vm2, created, err)
	}

	// Cross-region 3rd cloud VM is blocked by max_cloud_vms=2.
	if _, _, err := st.ReserveRunnerVMWithGuardrails(ctx, "test", makeAzureInput("az-3", "westus2", "az-03", "ra8-az-03"), minUnclaimedLease, guard); !errors.Is(err, ErrCapacityReached) {
		t.Fatalf("third azure reservation err = %v, want ErrCapacityReached", err)
	}

	// Proxmox overflow VM is unaffected by max_cloud_vms.
	pveIn := RunnerVMInput{
		ScaleSetID: 1, JobID: "pve-1", RunnerRequestID: 2, WorkflowRunID: 10, WorkflowAttempt: 1,
		Repository: "bsikar/ra8-firmware", WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
		CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9020", Location: "pve1",
		Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9020", TemplateID: "9001",
		TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
	}
	pveVM, created, err := st.ReserveRunnerVMWithGuardrails(ctx, "test", pveIn, minUnclaimedLease, guard)
	if err != nil || !created || pveVM.HourlyCostUSD != 0 {
		t.Fatalf("proxmox overflow reservation = (%+v, %v, %v)", pveVM, created, err)
	}

	// Backdate vm1 to 4 hours ago and release it; verify estimated_cost_usd and rolling 24h/30d spend.
	now := time.Now().UTC()
	if _, err := pool.Exec(ctx, `UPDATE runner_vms SET created_at=$2 WHERE id=$1`, vm1.ID, now.Add(-4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	released, err := st.ReleaseUnclaimedRunnerVM(ctx, "test", vm1.ID)
	if err != nil || released.State != "released" {
		t.Fatalf("ReleaseUnclaimedRunnerVM = (%+v, %v)", released, err)
	}
	if math.Abs(released.EstimatedCostUSD-2.0) > 0.05 {
		t.Fatalf("released EstimatedCostUSD = %.4f, want ~2.00", released.EstimatedCostUSD)
	}

	// Backdate vm2 to 36h ago (ended 30h ago -> outside 24h window, inside 30d window).
	if _, err := pool.Exec(ctx, `UPDATE runner_vms SET created_at=$2, ended_at=$3, state='released' WHERE id=$1`,
		vm2.ID, now.Add(-36*time.Hour), now.Add(-30*time.Hour)); err != nil {
		t.Fatal(err)
	}

	summary, err := st.CloudSpendSummary(ctx, now)
	if err != nil {
		t.Fatalf("CloudSpendSummary() error = %v", err)
	}
	if summary.ActiveCloudVMs != 0 {
		t.Fatalf("ActiveCloudVMs = %d, want 0", summary.ActiveCloudVMs)
	}
	if math.Abs(summary.Spend24hUSD-2.0) > 0.05 {
		t.Fatalf("Spend24hUSD = %.4f, want ~2.00", summary.Spend24hUSD)
	}
	if math.Abs(summary.Spend30dUSD-5.0) > 0.05 {
		t.Fatalf("Spend30dUSD = %.4f, want ~5.00", summary.Spend30dUSD)
	}

	// Daily cap ($1.50) blocks new cloud launch with ErrCloudSpendCapReached.
	dailyGuard := CloudGuardrailOptions{HourlyCostUSD: 0.50, DailySpendCapUSD: 1.50}
	if _, _, err := st.ReserveRunnerVMWithGuardrails(ctx, "test", makeAzureInput("az-daily", "centralus", "az-04", "ra8-az-04"), minUnclaimedLease, dailyGuard); !errors.Is(err, ErrCloudSpendCapReached) {
		t.Fatalf("daily cap reservation err = %v, want ErrCloudSpendCapReached", err)
	}

	// Monthly cap ($4.50) blocks even when daily cap is higher ($10.00).
	monthlyGuard := CloudGuardrailOptions{HourlyCostUSD: 0.50, DailySpendCapUSD: 10.0, MonthlySpendCapUSD: 4.50}
	if _, _, err := st.ReserveRunnerVMWithGuardrails(ctx, "test", makeAzureInput("az-monthly", "centralus", "az-05", "ra8-az-05"), minUnclaimedLease, monthlyGuard); !errors.Is(err, ErrCloudSpendCapReached) {
		t.Fatalf("monthly cap reservation err = %v, want ErrCloudSpendCapReached", err)
	}

	// Under both caps succeeds.
	okGuard := CloudGuardrailOptions{MaxCloudVMs: 2, HourlyCostUSD: 0.50, DailySpendCapUSD: 10.0, MonthlySpendCapUSD: 20.0}
	vmOK, created, err := st.ReserveRunnerVMWithGuardrails(ctx, "test", makeAzureInput("az-ok", "centralus", "az-06", "ra8-az-06"), minUnclaimedLease, okGuard)
	if err != nil || !created || vmOK.HourlyCostUSD != 0.50 {
		t.Fatalf("under-cap reservation = (%+v, %v, %v)", vmOK, created, err)
	}
}
