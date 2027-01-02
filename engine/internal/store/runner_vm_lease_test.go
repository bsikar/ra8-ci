//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	first, created, err := st.ReserveRunnerVM(ctx, "test", in, minUnclaimedLease)
	if err != nil || !created || first.UnclaimedDeadline.Sub(first.CreatedAt) != minUnclaimedLease {
		t.Fatalf("minimum reservation: created=%t lease=%s err=%v", created, first.UnclaimedDeadline.Sub(first.CreatedAt), err)
	}
	replayed, created, err := st.ReserveRunnerVM(ctx, "test", in, maxUnclaimedLease)
	if err != nil || created || replayed.ID != first.ID || !replayed.UnclaimedDeadline.Equal(first.UnclaimedDeadline) {
		t.Fatalf("replay did not retain the original reservation: created=%t err=%v", created, err)
	}
	in.JobID, in.InstanceID = "maximum", "9022"
	last, created, err := st.ReserveRunnerVM(ctx, "test", in, maxUnclaimedLease)
	if err != nil || !created || last.UnclaimedDeadline.Sub(last.CreatedAt) != maxUnclaimedLease {
		t.Fatalf("maximum reservation: created=%t lease=%s err=%v", created, last.UnclaimedDeadline.Sub(last.CreatedAt), err)
	}
	in.JobID, in.InstanceID = "out-of-bounds", "9023"
	for _, invalid := range []time.Duration{minUnclaimedLease - time.Microsecond, maxUnclaimedLease + time.Microsecond} {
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
	cloudVM, created, err := st.ReserveRunnerVM(ctx, "test", in, minUnclaimedLease)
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
	vm, created, err := st.ReserveRunnerVM(ctx, "test", in, maxUnclaimedLease)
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

func TestRepoScopedScaleSetIsolationAndPostBootTighten(t *testing.T) {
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
	schema := "ra8_ci_repo_" + strings.ReplaceAll(id, "-", "")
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

	fwIn := RunnerVMInput{
		ScaleSetID: 1, JobID: "shared-job-1", RunnerRequestID: 1, WorkflowRunID: 100, WorkflowAttempt: 1,
		Repository: "bsikar/ra8-firmware", WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main",
		CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9020", Location: "pve1",
		Scope: "pool", Storage: "storage", Name: "ra8-lab-ci-9020", TemplateID: "9001",
		TemplateName: "tpl", TemplateDigest: strings.Repeat("b", 40),
	}
	emuIn := fwIn
	emuIn.Repository = "bsikar/ra8-emulator"
	emuIn.WorkflowRef = "bsikar/ra8-emulator/.github/workflows/ci.yml@refs/heads/main"
	emuIn.InstanceID = "9025"
	emuIn.Name = "ra8-lab-ci-9025"

	fwVM, created, err := st.ReserveRunnerVM(ctx, "test", fwIn, 30*time.Minute)
	if err != nil || !created {
		t.Fatalf("ReserveRunnerVM(fw) = (%+v, %t, %v)", fwVM, created, err)
	}
	emuVM, created, err := st.ReserveRunnerVM(ctx, "test", emuIn, 30*time.Minute)
	if err != nil || !created {
		t.Fatalf("ReserveRunnerVM(emu) = (%+v, %t, %v)", emuVM, created, err)
	}

	gotFW, err := st.GetRunnerVMByRepoJob(ctx, "bsikar/ra8-firmware", 1, "shared-job-1")
	if err != nil || gotFW.ID != fwVM.ID {
		t.Fatalf("GetRunnerVMByRepoJob(fw) = (%+v, %v), want %s", gotFW, err, fwVM.ID)
	}
	gotEmu, err := st.GetRunnerVMByRepoJob(ctx, "bsikar/ra8-emulator", 1, "shared-job-1")
	if err != nil || gotEmu.ID != emuVM.ID {
		t.Fatalf("GetRunnerVMByRepoJob(emu) = (%+v, %v), want %s", gotEmu, err, emuVM.ID)
	}
	if n, err := st.CountActiveRunnerVMsForRepoScaleSet(ctx, "bsikar/ra8-firmware", 1); err != nil || n != 1 {
		t.Fatalf("CountActiveRunnerVMsForRepoScaleSet(fw) = (%d, %v), want 1", n, err)
	}
	if n, err := st.CountActiveRunnerVMsForInstances(ctx, "proxmox", "pve1", []string{"9021"}); err != nil || n != 0 {
		t.Fatalf("CountActiveRunnerVMsForInstances([9021]) = (%d, %v), want 0 (unoccupied while 9020/9025 active)", n, err)
	}
	if n, err := st.CountActiveRunnerVMsForInstances(ctx, "proxmox", "pve1", []string{"9025"}); err != nil || n != 1 {
		t.Fatalf("CountActiveRunnerVMsForInstances([9025]) = (%d, %v), want 1", n, err)
	}
	if n, err := st.CountActiveRunnerVMsForInstances(ctx, "proxmox", "pve1", []string{"9020", "9021", "9025"}); err != nil || n != 2 {
		t.Fatalf("CountActiveRunnerVMsForInstances([9020,9021,9025]) = (%d, %v), want 2", n, err)
	}
	if n, err := st.CountActiveRunnerVMsForInstances(ctx, "proxmox", "pve1", nil); err != nil || n != 0 {
		t.Fatalf("CountActiveRunnerVMsForInstances(nil) = (%d, %v), want 0", n, err)
	}

	// Expire only firmware VM and verify emulator VM is not listed.
	if _, changed, err := st.ExpireUnclaimedRunnerVM(ctx, "test", fwVM.ID); err != nil || !changed {
		t.Fatalf("ExpireUnclaimedRunnerVM(fw) = (%t, %v)", changed, err)
	}
	dueFW, err := st.ListExpiredUnclaimedRunnerVMsForRepo(ctx, "bsikar/ra8-firmware", 1, time.Now().UTC(), 10)
	if err != nil || len(dueFW) != 1 || dueFW[0].ID != fwVM.ID {
		t.Fatalf("ListExpiredUnclaimedRunnerVMsForRepo(fw) = (%+v, %v)", dueFW, err)
	}
	dueEmu, err := st.ListExpiredUnclaimedRunnerVMsForRepo(ctx, "bsikar/ra8-emulator", 1, time.Now().UTC(), 10)
	if err != nil || len(dueEmu) != 0 {
		t.Fatalf("ListExpiredUnclaimedRunnerVMsForRepo(emu) = (%+v, %v), want empty", dueEmu, err)
	}

	// Repo-scoped inbox isolation for identical scale_set_id/session_id/message_id.
	if err := st.SaveGitHubMessageForRepository(ctx, "bsikar/ra8-firmware", "1", "sess-1", "1", json.RawMessage(`{"repo":"fw"}`)); err != nil {
		t.Fatalf("SaveGitHubMessageForRepository(fw) error = %v", err)
	}
	if err := st.SaveGitHubMessageForRepository(ctx, "bsikar/ra8-emulator", "1", "sess-1", "1", json.RawMessage(`{"repo":"emu"}`)); err != nil {
		t.Fatalf("SaveGitHubMessageForRepository(emu) error = %v", err)
	}
	compactJSON := func(raw json.RawMessage) string {
		var buf bytes.Buffer
		if err := json.Compact(&buf, raw); err != nil {
			return string(raw)
		}
		return buf.String()
	}
	pendingFW, err := st.ListPendingGitHubMessagesForRepoScaleSet(ctx, "bsikar/ra8-firmware", "1", 10)
	if err != nil || len(pendingFW) != 1 || compactJSON(pendingFW[0].Payload) != `{"repo":"fw"}` {
		t.Fatalf("ListPendingGitHubMessagesForRepoScaleSet(fw) = (%+v, %v)", pendingFW, err)
	}
	if err := st.MarkGitHubMessageProcessedForRepository(ctx, "bsikar/ra8-firmware", "1", "sess-1", "1"); err != nil {
		t.Fatalf("MarkGitHubMessageProcessedForRepository(fw) error = %v", err)
	}
	pendingEmu, err := st.ListPendingGitHubMessagesForRepoScaleSet(ctx, "bsikar/ra8-emulator", "1", 10)
	if err != nil || len(pendingEmu) != 1 || compactJSON(pendingEmu[0].Payload) != `{"repo":"emu"}` {
		t.Fatalf("ListPendingGitHubMessagesForRepoScaleSet(emu) = (%+v, %v)", pendingEmu, err)
	}

	// Post-boot bootstrap evidence tightens unclaimed_deadline to ~2m.
	if _, err := pool.Exec(ctx, "UPDATE runner_vms SET state='running' WHERE id=$1", emuVM.ID); err != nil {
		t.Fatal(err)
	}
	evID, _ := NewID()
	sha := strings.Repeat("d", 64)
	now := time.Now().UTC()
	if err := st.RecordRunnerVMBootstrapEvidence(ctx, "test", RunnerVMBootstrapEvidence{
		ReservationID: emuVM.ID, InstanceID: "9025", CommitSHA: emuIn.CommitSHA,
		GuestOS: "linux", GuestArchitecture: "amd64", ServiceAccount: "ra8ci",
		RunnerBinarySHA256: sha, AgentBinarySHA256: sha, ReadinessSHA256: sha, JITConfigSHA256: sha,
		JITConfigExpiresAt: now.Add(30 * time.Minute), EvidenceID: evID,
		StartedAt: now.Add(-10 * time.Second), CompletedAt: now, PreparedAt: now,
		PostBootIdleTimeout: 2 * time.Minute,
	}); err != nil {
		t.Fatalf("RecordRunnerVMBootstrapEvidence() error = %v", err)
	}
	tightened, err := st.GetRunnerVM(ctx, emuVM.ID)
	if err != nil {
		t.Fatal(err)
	}
	if delta := tightened.UnclaimedDeadline.Sub(now); delta > 2*time.Minute+5*time.Second || delta <= 0 {
		t.Fatalf("tightened deadline delta = %s, want ~2m", delta)
	}
}

func TestPartialJobUniqueAllowsOverflowAfterReleasedPrimary(t *testing.T) {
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
	schema := "ra8_ci_partial_uniq_" + strings.ReplaceAll(id, "-", "")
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

	// Verify 0038 dropped the table-wide UNIQUE constraint and created both partial unique indexes.
	var constraintCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM pg_constraint c
		JOIN pg_namespace n ON n.oid = c.connamespace
		WHERE n.nspname = $1 AND c.conname = 'runner_vms_repo_scale_set_attempt_job_key'`, schema).Scan(&constraintCount); err != nil {
		t.Fatalf("check pg_constraint: %v", err)
	}
	if constraintCount != 0 {
		t.Fatalf("global constraint runner_vms_repo_scale_set_attempt_job_key still exists (count=%d)", constraintCount)
	}
	for _, idxName := range []string{"runner_vms_repo_scale_set_attempt_job_key", "runner_vms_one_job_idx"} {
		var indexDef string
		if err := pool.QueryRow(ctx, `SELECT indexdef FROM pg_indexes
			WHERE schemaname = $1 AND tablename = 'runner_vms' AND indexname = $2`, schema, idxName).Scan(&indexDef); err != nil {
			t.Fatalf("query index %s: %v", idxName, err)
		}
		if !strings.Contains(indexDef, "CREATE UNIQUE INDEX") || !strings.Contains(indexDef, "state <> 'released'") {
			t.Fatalf("index %s is not a partial unique index on state <> 'released': %s", idxName, indexDef)
		}
	}

	primaryIn := RunnerVMInput{
		ScaleSetID: 7, JobID: "overflow-job-1", RunnerRequestID: 10, WorkflowRunID: 500, WorkflowAttempt: 1,
		Repository: "bsikar/ra8-emulator", WorkflowRef: "bsikar/ra8-emulator/.github/workflows/ci.yml@refs/heads/dev",
		CommitSHA: strings.Repeat("a", 40), Provider: "azure", InstanceID: "az-01", Location: "centralus",
		Scope: "rg-ra8ci", Storage: "NvmeDisk", Name: "ra8-az-01", TemplateID: "img-1",
		TemplateName: "tpl-linux", TemplateDigest: strings.Repeat("b", 40),
	}
	overflowIn := primaryIn
	overflowIn.Provider = "proxmox"
	overflowIn.InstanceID = "9025"
	overflowIn.Location = "pve1"
	overflowIn.Scope = "ra8-tf-lab"
	overflowIn.Storage = "ra8-tf-lab"
	overflowIn.Name = "ra8-lab-ci-9025"
	overflowIn.TemplateID = "9001"
	overflowIn.TemplateName = "tpl-pve"

	// 1. Reserve on primary tier.
	primaryVM, created, err := st.ReserveRunnerVM(ctx, "test", primaryIn, minUnclaimedLease)
	if err != nil || !created {
		t.Fatalf("ReserveRunnerVM(primary) = (%+v, %t, %v)", primaryVM, created, err)
	}

	// 2. While primary is active, overflow reservation for the same job_id is blocked.
	if _, _, err := st.ReserveRunnerVM(ctx, "test", overflowIn, minUnclaimedLease); !errors.Is(err, ErrConflict) {
		t.Fatalf("ReserveRunnerVM(overflow while primary active) err = %v, want ErrConflict", err)
	}
	dupID, _ := NewID()
	dupOpID, _ := NewID()
	_, rawErr := pool.Exec(ctx, `INSERT INTO runner_vms
		(id,scale_set_id,job_id,runner_request_id,workflow_run_id,workflow_attempt,
		repository,workflow_ref,commit_sha,provider,instance_id,location,scope,storage,vm_name,
		template_id,template_name,template_digest,creation_operation_id,state,unclaimed_deadline)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,'reserved',clock_timestamp() + interval '5 minutes')`,
		dupID, overflowIn.ScaleSetID, overflowIn.JobID, overflowIn.RunnerRequestID, overflowIn.WorkflowRunID,
		overflowIn.WorkflowAttempt, overflowIn.Repository, overflowIn.WorkflowRef, overflowIn.CommitSHA,
		overflowIn.Provider, overflowIn.InstanceID, overflowIn.Location, overflowIn.Scope, overflowIn.Storage,
		overflowIn.Name, overflowIn.TemplateID, overflowIn.TemplateName, overflowIn.TemplateDigest, dupOpID)
	var pgErr *pgconn.PgError
	if !errors.As(rawErr, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("direct duplicate active insert err = %v, want SQLSTATE 23505", rawErr)
	}

	// 3. Reap/release the failed primary reservation.
	releasedPrimary, err := st.ReleaseUnclaimedRunnerVM(ctx, "test", primaryVM.ID)
	if err != nil || releasedPrimary.State != "released" {
		t.Fatalf("ReleaseUnclaimedRunnerVM(primary) = (%+v, %v)", releasedPrimary, err)
	}
	if _, err := st.GetActiveRunnerVMByRepoJob(ctx, primaryIn.Repository, primaryIn.ScaleSetID, primaryIn.JobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetActiveRunnerVMByRepoJob(after release) err = %v, want ErrNotFound", err)
	}
	hist, err := st.GetRunnerVMByRepoJob(ctx, primaryIn.Repository, primaryIn.ScaleSetID, primaryIn.JobID)
	if err != nil || hist.ID != primaryVM.ID || hist.State != "released" {
		t.Fatalf("GetRunnerVMByRepoJob(history fallback) = (%+v, %v), want released %s", hist, err, primaryVM.ID)
	}

	// 4. Overflow tier now inserts a fresh active reservation for the exact same job identity.
	overflowVM, created, err := st.ReserveRunnerVM(ctx, "test", overflowIn, minUnclaimedLease)
	if err != nil || !created || overflowVM.ID == primaryVM.ID || overflowVM.Provider != "proxmox" {
		t.Fatalf("ReserveRunnerVM(overflow after primary released) = (%+v, %t, %v)", overflowVM, created, err)
	}

	// 5. Verify historical released primary row is still intact alongside the active overflow row.
	var totalRows int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM runner_vms WHERE repository=$1 AND scale_set_id=$2 AND job_id=$3`,
		primaryIn.Repository, primaryIn.ScaleSetID, primaryIn.JobID).Scan(&totalRows); err != nil {
		t.Fatal(err)
	}
	if totalRows != 2 {
		t.Fatalf("runner_vms rows for job = %d, want 2 (1 released primary + 1 active overflow)", totalRows)
	}

	// 6. Even if the active row has an older created_at than the released row,
	// job-identity lookups must prefer the active (state <> 'released') row.
	if _, err := pool.Exec(ctx, `UPDATE runner_vms SET created_at = $2 WHERE id = $1`,
		overflowVM.ID, primaryVM.CreatedAt.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	gotRepo, err := st.GetRunnerVMByRepoJob(ctx, overflowIn.Repository, overflowIn.ScaleSetID, overflowIn.JobID)
	if err != nil || gotRepo.ID != overflowVM.ID || gotRepo.Provider != "proxmox" {
		t.Fatalf("GetRunnerVMByRepoJob() = (%+v, %v), want active %s", gotRepo, err, overflowVM.ID)
	}
	gotByJob, err := st.GetRunnerVMByJob(ctx, overflowIn.ScaleSetID, overflowIn.JobID)
	if err != nil || gotByJob.ID != overflowVM.ID {
		t.Fatalf("GetRunnerVMByJob() = (%+v, %v), want active %s", gotByJob, err, overflowVM.ID)
	}
	gotActive, err := st.GetActiveRunnerVMByRepoJob(ctx, overflowIn.Repository, overflowIn.ScaleSetID, overflowIn.JobID)
	if err != nil || gotActive.ID != overflowVM.ID {
		t.Fatalf("GetActiveRunnerVMByRepoJob() = (%+v, %v), want active %s", gotActive, err, overflowVM.ID)
	}

	// 7. Replaying overflow reservation is idempotent; a conflicting third active tier is rejected.
	replayed, created, err := st.ReserveRunnerVM(ctx, "test", overflowIn, maxUnclaimedLease)
	if err != nil || created || replayed.ID != overflowVM.ID {
		t.Fatalf("ReserveRunnerVM(overflow replay) = (%+v, %t, %v), want (%s, false, nil)", replayed, created, err, overflowVM.ID)
	}
	gcpIn := overflowIn
	gcpIn.Provider = "gcp"
	gcpIn.InstanceID = "gcp-01"
	gcpIn.Name = "ra8-gcp-01"
	if _, _, err := st.ReserveRunnerVM(ctx, "test", gcpIn, minUnclaimedLease); !errors.Is(err, ErrConflict) {
		t.Fatalf("ReserveRunnerVM(third active tier) err = %v, want ErrConflict", err)
	}

	// 8. Releasing the overflow reservation also succeeds and preserves both historical released rows.
	releasedOverflow, err := st.ReleaseUnclaimedRunnerVM(ctx, "test", overflowVM.ID)
	if err != nil || releasedOverflow.State != "released" {
		t.Fatalf("ReleaseUnclaimedRunnerVM(overflow) = (%+v, %v)", releasedOverflow, err)
	}
	if _, err := st.GetActiveRunnerVMByRepoJob(ctx, overflowIn.Repository, overflowIn.ScaleSetID, overflowIn.JobID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetActiveRunnerVMByRepoJob(all released) err = %v, want ErrNotFound", err)
	}
}
