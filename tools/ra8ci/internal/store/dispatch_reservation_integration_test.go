//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/catalog"
	"github.com/bsikar/ra8ci/internal/protocol"
	"github.com/jackc/pgx/v5/pgxpool"
)

func enrollReservationAgent(t *testing.T, pool *pgxpool.Pool, repository, enrollmentReservationID string) []byte {
	t.Helper()
	ctx := context.Background()
	cert := []byte("reservation-agent-" + mustID(t))
	fingerprint := sha256.Sum256(cert)
	principal := "reservation-principal-" + mustID(t)
	if _, err := pool.Exec(ctx, `INSERT INTO api_principals
		(cert_sha256,principal_id,kind,expires_at)
		VALUES ($1,$2,'agent',clock_timestamp()+interval '1 hour')`,
		hex.EncodeToString(fingerprint[:]), principal); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO api_grants(principal_id,repository,role)
		VALUES ($1,$2,'agent_executor')`, principal, repository); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents(id,principal_id,host_class,version,
		capabilities,capacity,state,enrollment_reservation_id)
		VALUES ($1,$2,'linux-vm','test','{"os":"linux"}'::jsonb,1,'healthy',$3)`,
		mustID(t), principal, nullable(enrollmentReservationID)); err != nil {
		t.Fatal(err)
	}
	return cert
}

func reserveForRepo(t *testing.T, st *Store, repository, commit string) RunnerVM {
	t.Helper()
	in := runnerVMTestInput(t)
	in.Repository = repository
	in.CommitSHA = commit
	if in.VMID == in.TemplateVMID {
		in.VMID++
	}
	vm, created, err := st.ReserveRunnerVM(context.Background(), "scaler", in, testUnclaimedDeadline())
	if err != nil || !created {
		t.Fatalf("ReserveRunnerVM: created=%v err=%v", created, err)
	}
	return vm
}

func queueSingleTaskRun(t *testing.T, st *Store, cat *catalog.Catalog, repository, commit, reservationID string) Run {
	t.Helper()
	run, err := st.CreateRun(context.Background(), CreateRunInput{
		Trigger: "integration", ActorID: "integration-submitter",
		Repository: repository, Branch: "test",
		CommitSHA: commit, SnapshotSHA256: strings.Repeat("b", 64),
		CatalogSHA256: cat.Digest(),
		Tasks: []TaskInput{{
			Key: "ascii", Name: "ascii",
			Arguments: json.RawMessage(`{"argv":[]}`), Tier: "required",
			Scope: "safe-local-read-only", HostClass: "safe-local-read-only",
			DeadlineSeconds: 1800, ReservationID: reservationID,
		}},
	})
	if err != nil {
		t.Fatalf("CreateRun(reservation=%q): %v", reservationID, err)
	}
	return run
}

func TestIntegrationReservationClaimsStayPartitionedFromUnboundAndOtherReservations(t *testing.T) {
	st, pool := integrationStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	commit := strings.Repeat("a", 40)
	repository := "fixture-owner/ra8ci-reservation-partition-" + mustID(t)
	facts := protocol.HostFacts{
		Cores: 4, RAMBytes: 8 << 30, RAMFreeBytes: 4 << 30,
		Load1: 0.5, LoadKind: "linux_load1", OS: "linux", Arch: "amd64",
		CapturedAt: time.Now().UTC(),
	}

	vmTarget := reserveForRepo(t, st, repository, commit)
	vmOther := reserveForRepo(t, st, repository, commit)
	vmEmpty := reserveForRepo(t, st, repository, commit)

	boundRun := queueSingleTaskRun(t, st, cat, repository, commit, vmTarget.ID)
	_ = queueSingleTaskRun(t, st, cat, repository, commit, vmOther.ID)

	pollerCert := enrollReservationAgent(t, pool, repository, "")
	if got, err := st.ClaimAgentTask(ctx, pollerCert, facts, cat, commit); err != nil || got != nil {
		t.Fatalf("unbound poller received reservation-bound task: got=%+v err=%v", got, err)
	}
	if _, err := st.StartAttempt(ctx, testStart(boundRun.Tasks[0].ID)); !errors.Is(err, ErrConflict) {
		t.Fatalf("unfenced StartAttempt took reservation-bound task: %v", err)
	}

	// Queue an unbound task too; a reservation-bound claim for vmEmpty must
	// still refuse to take unbound work or vmTarget/vmOther's work.
	_ = queueSingleTaskRun(t, st, cat, repository, commit, "")
	emptyGuestCert := enrollReservationAgent(t, pool, repository, vmEmpty.ID)
	if got, err := st.ClaimAgentReservationTask(ctx, emptyGuestCert, vmEmpty.ID, facts, cat, commit); err != nil || got != nil {
		t.Fatalf("empty reservation received unbound or foreign task: got=%+v err=%v", got, err)
	}
	if _, err := st.ClaimAgentTask(ctx, emptyGuestCert, facts, cat, commit); !errors.Is(err, ErrDenied) {
		t.Fatalf("reservation-enrolled guest was allowed to poll unbound: %v", err)
	}
	if _, err := st.ClaimAgentReservationTask(ctx, emptyGuestCert, vmTarget.ID, facts, cat, commit); !errors.Is(err, ErrDenied) {
		t.Fatalf("reservation-enrolled guest claimed a different reservation: %v", err)
	}

	targetGuestCert := enrollReservationAgent(t, pool, repository, vmTarget.ID)
	grant, err := st.ClaimAgentReservationTask(ctx, targetGuestCert, vmTarget.ID, facts, cat, commit)
	if err != nil || grant == nil || grant.ReservationID != vmTarget.ID || grant.Validate() != nil {
		t.Fatalf("matching reservation claim failed: grant=%+v err=%v", grant, err)
	}
	replayed, err := st.ClaimAgentReservationTask(ctx, targetGuestCert, vmTarget.ID, facts, cat, commit)
	if err != nil || replayed == nil || replayed.AssignmentID != grant.AssignmentID || replayed.ReservationID != vmTarget.ID {
		t.Fatalf("issued reservation replay failed: replayed=%+v err=%v", replayed, err)
	}
	claimedVM, err := st.GetRunnerVM(ctx, vmTarget.ID)
	if err != nil || claimedVM.ClaimedAt == nil {
		t.Fatalf("claiming bound task did not stamp runner_vms.claimed_at: vm=%+v err=%v", claimedVM, err)
	}
}

func TestIntegrationDuplicateTaskReservationBindingIsRefused(t *testing.T) {
	st, _ := integrationStore(t)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	commit := strings.Repeat("a", 40)
	repository := "fixture-owner/ra8ci-reservation-dup-" + mustID(t)
	vm := reserveForRepo(t, st, repository, commit)

	_ = queueSingleTaskRun(t, st, cat, repository, commit, vm.ID)
	_, err = st.CreateRun(context.Background(), CreateRunInput{
		Trigger: "integration", ActorID: "integration-submitter",
		Repository: repository, Branch: "test",
		CommitSHA: commit, SnapshotSHA256: strings.Repeat("b", 64),
		CatalogSHA256: cat.Digest(),
		Tasks: []TaskInput{{
			Key: "ascii", Name: "ascii",
			Arguments: json.RawMessage(`{"argv":[]}`), Tier: "required",
			Scope: "safe-local-read-only", HostClass: "safe-local-read-only",
			DeadlineSeconds: 1800, ReservationID: vm.ID,
		}},
	})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("re-binding an already bound reservation answered %v; want ErrConflict", err)
	}
}
