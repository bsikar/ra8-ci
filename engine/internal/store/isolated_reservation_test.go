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

func TestIsolatedReservationClaimsAndCompletesWritableTask(t *testing.T) {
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
	schema := "isolated_reservation_" + strings.ReplaceAll(suffix, "-", "")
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
	raw = []byte(strings.Replace(string(raw), "safe-local-read-only", "safe-local-write-working-tree", 1))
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
	const repository = "example/firmware"
	revision := strings.Repeat("a", 40)
	snapshot := strings.Repeat("b", 64)
	facts := protocol.HostFacts{OS: "linux", Arch: "amd64", Cores: 1, RAMBytes: 1024,
		LoadKind: "linux_load1", CapturedAt: time.Now()}
	vm, _, err := st.ReserveRunnerVM(ctx, "test", RunnerVMInput{
		ScaleSetID: 1, JobID: "isolated-build", RunnerRequestID: 1, WorkflowRunID: 1, WorkflowAttempt: 1,
		Repository: repository, WorkflowRef: "refs/heads/main", CommitSHA: revision,
		Provider: "proxmox", InstanceID: "9020",
		Location: "test", Scope: "test", Storage: "test", Name: "ra8-lab-test",
		TemplateID: "9001", TemplateName: "ra8-lab-template", TemplateDigest: revision,
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	enroll := func(principal, reservation string, isolated bool) []byte {
		t.Helper()
		cert := []byte(principal)
		hash := fmt.Sprintf("%x", sha256.Sum256(cert))
		id, err := NewID()
		if err != nil {
			t.Fatal(err)
		}
		exec("INSERT INTO api_principals VALUES ($1,$2,'agent',NULL,clock_timestamp()+interval '1 hour')", hash, principal)
		exec("INSERT INTO agents (id,principal_id,host_class,version,capabilities,enrollment_reservation_id,capacity,state) "+
			"VALUES ($1,$2,'linux-vm','test',jsonb_build_object('os','linux','isolated_worktree',$3::boolean),NULLIF($4,'')::uuid,1,'healthy')",
			id, principal, isolated, reservation)
		exec("INSERT INTO api_grants (principal_id,repository,role) VALUES ($1,$2,'agent_executor')", principal, repository)
		return cert
	}
	unbound := enroll("unbound", "", true)
	bound := enroll("bound", vm.ID, true)
	run, err := st.CreateRun(ctx, CreateRunInput{ActorID: "test", Trigger: "cli", Repository: repository,
		Branch: "main", CommitSHA: revision, CatalogSHA256: cat.Digest(), SnapshotSHA256: snapshot,
		Tasks: []TaskInput{{Key: "check", Name: definition.Name, Tier: definition.Tier, Scope: definition.Scope,
			DeadlineSeconds: definition.DeadlineSeconds, Arguments: []byte("{\"argv\":[]}"), ReservationID: vm.ID}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sources, err := NewWorkerSourcePolicy("", map[string][]string{repository: {revision}})
	if err != nil {
		t.Fatal(err)
	}
	claim := func(cert []byte, isolated bool) (*protocol.Assignment, error) {
		return st.ClaimAgentReservationTask(ctx, cert, vm.ID, facts, cat, sources, isolated)
	}
	expectDenied := func(label string, cert []byte, isolated bool) {
		t.Helper()
		if assignment, err := claim(cert, isolated); !errors.Is(err, ErrConflict) || assignment != nil {
			t.Fatalf("%s: expected refusal, got %v, %v", label, assignment, err)
		}
	}
	expectDenied("reservation has not started", bound, true)
	exec("UPDATE runner_vms SET state='running' WHERE id=$1", vm.ID)
	expectDenied("unbound certificate", unbound, true)
	exec("UPDATE agents SET capabilities=capabilities || jsonb_build_object('isolated_worktree',false) WHERE principal_id='bound'")
	expectDenied("no enrollment approval", bound, true)
	exec("UPDATE agents SET capabilities=capabilities || jsonb_build_object('isolated_worktree',true) WHERE principal_id='bound'")
	expectDenied("no isolation request", bound, false)
	assignment, err := claim(bound, true)
	if err != nil || assignment == nil || assignment.ReservationID != vm.ID {
		t.Fatalf("approved claim: %v, %v", assignment, err)
	}
	expectDenied("unisolated replay", bound, false)
	replay, err := claim(bound, true)
	if err != nil || replay == nil || replay.AssignmentID != assignment.AssignmentID {
		t.Fatalf("approved replay: %v, %v", replay, err)
	}

	ack := protocol.Ack{SchemaVersion: protocol.Version, AssignmentID: assignment.AssignmentID,
		AttemptID: assignment.AttemptID, AssignmentVersion: assignment.AssignmentVersion,
		FencingToken: assignment.FencingToken, CatalogSHA256: cat.Digest(),
		SourceSnapshotSHA256: snapshot, HostFacts: facts}
	if err := st.AcknowledgeAgentAssignment(ctx, bound, ack); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	end := start.Add(time.Millisecond)
	facts.CapturedAt = start
	endFacts := facts
	endFacts.CapturedAt = end
	code := 0
	emptyHash := fmt.Sprintf("%x", sha256.Sum256(nil))
	receipt := protocol.TerminalReceipt{SchemaVersion: protocol.Version, AssignmentID: assignment.AssignmentID,
		AttemptID: assignment.AttemptID, AssignmentVersion: assignment.AssignmentVersion,
		FencingToken: assignment.FencingToken, Outcome: "succeeded", ChildExitCode: &code,
		EvidenceComplete: true, StartedAt: start, EndedAt: end, DurationNS: end.Sub(start).Nanoseconds(),
		CatalogSHA256: cat.Digest(), SourceSnapshotSHA256: snapshot, HostFactsAtStart: facts, HostFactsAtEnd: endFacts,
		Steps: []protocol.StepSummary{{Name: definition.Steps[0].Name, StartedAt: start, EndedAt: end,
			DurationNS: end.Sub(start).Nanoseconds(), StdoutSHA256: emptyHash, StderrSHA256: emptyHash}},
	}
	if err := st.CompleteAgentAttempt(ctx, unbound, receipt, cat); !errors.Is(err, ErrConflict) {
		t.Fatalf("unbound certificate filed a writable receipt: %v", err)
	}
	if err := st.CompleteAgentAttempt(ctx, bound, receipt, cat); err != nil {
		t.Fatal(err)
	}
	done, err := st.GetRun(ctx, run.ID)
	if err != nil || done.State != "terminal" || len(done.Tasks) != 1 || done.Tasks[0].State != "succeeded" {
		t.Fatalf("stored result: %+v, %v", done, err)
	}
}
