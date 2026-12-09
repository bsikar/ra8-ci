//go:build integration

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWorkerSourcePolicyAtClaim(t *testing.T) {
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
	suffix, err := NewID()
	if err != nil {
		t.Fatal(err)
	}
	schema := "worker_source_" + strings.ReplaceAll(suffix, "-", "")
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	config = config.Copy()
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := migrations.Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	st := &Store{pool: pool}

	raw, err := os.ReadFile("../../examples/integration/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := catalog.CanonicalJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Parse(raw, fmt.Sprintf("%x", sha256.Sum256(canonical)))
	if err != nil {
		t.Fatal(err)
	}
	definition, ok := cat.Task("self-check")
	if !ok {
		t.Fatal("test catalog has no self-check task")
	}
	firmware := "example/firmware"
	emulator := "example/emulator"
	firmwareCommit, emulatorCommit := strings.Repeat("a", 40), strings.Repeat("b", 40)
	policy, err := NewWorkerSourcePolicy(emulatorCommit, map[string][]string{
		firmware: {firmwareCommit}, emulator: {emulatorCommit},
	})
	if err != nil {
		t.Fatal(err)
	}
	facts := protocol.HostFacts{OS: "linux", Arch: "amd64", Cores: 1, RAMBytes: 1024,
		LoadKind: "linux_load1", CapturedAt: time.Now()}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	enroll := func(principal, reservation string) []byte {
		t.Helper()
		cert := []byte(principal)
		hash := fmt.Sprintf("%x", sha256.Sum256(cert))
		id, err := NewID()
		if err != nil {
			t.Fatal(err)
		}
		exec("INSERT INTO api_principals VALUES ($1,$2,'agent',NULL,clock_timestamp()+interval '1 hour')", hash, principal)
		exec("INSERT INTO agents (id,principal_id,host_class,version,capabilities,enrollment_reservation_id,capacity,state) "+
			"VALUES ($1,$2,'linux-vm','test','{\"os\":\"linux\"}'::jsonb,NULLIF($3,'')::uuid,1,'healthy')", id, principal, reservation)
		exec("INSERT INTO api_grants (principal_id,repository,role) VALUES ($1,$2,'agent_executor'),($1,$3,'agent_executor')",
			principal, firmware, emulator)
		return cert
	}
	submit := func(repository, commit, reservation string) {
		t.Helper()
		_, err := st.CreateRun(ctx, CreateRunInput{ActorID: "test", Trigger: "cli", Repository: repository,
			Branch: "main", CommitSHA: commit, CatalogSHA256: cat.Digest(), SnapshotSHA256: strings.Repeat("a", 64),
			Tasks: []TaskInput{{Key: "check", Name: definition.Name, Tier: definition.Tier, Scope: definition.Scope,
				DeadlineSeconds: definition.DeadlineSeconds, Arguments: []byte("{\"argv\":[]}"), ReservationID: reservation}},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	ordinary := enroll("ordinary", "")
	submit(firmware, emulatorCommit, "")
	assignment, err := st.ClaimAgentTask(ctx, ordinary, facts, cat, policy)
	if err != nil || assignment != nil {
		t.Fatalf("ordinary claim accepted another repository's commit: assignment=%v err=%v", assignment, err)
	}
	submit(firmware, firmwareCommit, "")
	assignment, err = st.ClaimAgentTask(ctx, ordinary, facts, cat, policy)
	if err != nil || assignment == nil || assignment.Source.Commit != firmwareCommit {
		t.Fatalf("ordinary claim did not select the approved revision: assignment=%v err=%v", assignment, err)
	}
	tightened, err := NewWorkerSourcePolicy("", map[string][]string{emulator: {emulatorCommit}})
	if err != nil {
		t.Fatal(err)
	}
	assignment, err = st.ClaimAgentTask(ctx, ordinary, facts, cat, tightened)
	if err != nil || assignment != nil {
		t.Fatalf("ordinary replay accepted a removed approval: assignment=%v err=%v", assignment, err)
	}

	reserve := func(job, commit, instanceID string) RunnerVM {
		t.Helper()
		vm, _, err := st.ReserveRunnerVM(ctx, "test", RunnerVMInput{
			ScaleSetID: 1, JobID: job, RunnerRequestID: 1, WorkflowRunID: 1, WorkflowAttempt: 1,
			Repository: emulator, WorkflowRef: "refs/heads/main", CommitSHA: commit,
			Provider: "proxmox", InstanceID: instanceID,
			Location: "test", Scope: "test", Storage: "test", Name: "ra8-lab-test",
			TemplateID: "9001", TemplateName: "ra8-lab-template", TemplateDigest: strings.Repeat("c", 40),
		}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return vm
	}
	mismatch := reserve("mismatch", firmwareCommit, "9020")
	cert := enroll("mismatch", mismatch.ID)
	submit(emulator, firmwareCommit, mismatch.ID)
	if _, err := st.ClaimAgentReservationTask(ctx, cert, mismatch.ID, facts, cat, policy, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("reservation claim with another repository's commit: want ErrConflict, got %v", err)
	}
	approved := reserve("approved", emulatorCommit, "9022")
	cert = enroll("approved", approved.ID)
	submit(emulator, emulatorCommit, approved.ID)
	assignment, err = st.ClaimAgentReservationTask(ctx, cert, approved.ID, facts, cat, policy, false)
	if err != nil || assignment == nil || assignment.Source.Commit != emulatorCommit || assignment.ReservationID != approved.ID {
		t.Fatalf("approved reservation claim: assignment=%v err=%v", assignment, err)
	}
	replay, err := st.ClaimAgentReservationTask(ctx, cert, approved.ID, facts, cat, policy, false)
	if err != nil || replay == nil || replay.AssignmentID != assignment.AssignmentID {
		t.Fatalf("approved reservation replay: assignment=%v err=%v", replay, err)
	}
}
