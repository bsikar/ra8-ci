//go:build integration

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func insertTestPrincipal(t *testing.T, pool *pgxpool.Pool, kind string) string {
	t.Helper()
	id := mustID(t)
	cert := []byte("principal-" + id)
	fingerprint := sha256.Sum256(cert)
	principal := "principal-" + id
	_, err := pool.Exec(context.Background(), `INSERT INTO api_principals
		(cert_sha256, principal_id, kind, expires_at)
		VALUES ($1, $2, $3, clock_timestamp() + interval '1 hour')`,
		hex.EncodeToString(fingerprint[:]), principal, kind)
	if err != nil {
		t.Fatalf("insert principal: %v", err)
	}
	return principal
}

func insertTestGrant(pool *pgxpool.Pool, principal, repo, role, boardID string) error {
	_, err := pool.Exec(context.Background(), `INSERT INTO api_grants
		(principal_id, repository, role, board_id)
		VALUES ($1, $2, $3, $4)`, principal, repo, role, boardID)
	return err
}

func insertTestAgent(t *testing.T, pool *pgxpool.Pool, principal string) error {
	t.Helper()
	_, err := pool.Exec(context.Background(), `INSERT INTO agents
		(id, principal_id, host_class, version, capabilities, capacity, state)
		VALUES ($1, $2, 'linux-vm', 'test', '{"os":"linux"}'::jsonb, 1, 'healthy')`,
		mustID(t), principal)
	return err
}

func assertCheckViolation(t *testing.T, err error, action string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s unexpectedly succeeded, want SQLSTATE 23514", action)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("%s failed with %v, want SQLSTATE 23514", action, err)
	}
}

func TestRoleExclusivityClientThenMachineGrantRefused(t *testing.T) {
	_, pool := integrationStore(t)
	principal := insertTestPrincipal(t, pool, KindHuman)
	repo := "repo-" + mustID(t)

	if err := insertTestGrant(pool, principal, repo, "submitter", ""); err != nil {
		t.Fatalf("insert submitter: %v", err)
	}
	err := insertTestGrant(pool, principal, repo, "agent_executor", "")
	assertCheckViolation(t, err, "insert agent_executor after submitter")
}

func TestRoleExclusivityMachineThenClientGrantRefused(t *testing.T) {
	_, pool := integrationStore(t)
	principal := insertTestPrincipal(t, pool, KindBoardAgent)
	repo := "repo-" + mustID(t)

	if err := insertTestGrant(pool, principal, repo, "board_agent", "board-1"); err != nil {
		t.Fatalf("insert board_agent: %v", err)
	}
	err := insertTestGrant(pool, principal, repo, "observer", "")
	assertCheckViolation(t, err, "insert observer after board_agent")
}

func TestRoleExclusivityAgentRowThenClientGrantRefused(t *testing.T) {
	_, pool := integrationStore(t)
	principal := insertTestPrincipal(t, pool, KindAgent)
	repo := "repo-" + mustID(t)

	if err := insertTestAgent(t, pool, principal); err != nil {
		t.Fatalf("insert agent: %v", err)
	}
	err := insertTestGrant(pool, principal, repo, "observer", "")
	assertCheckViolation(t, err, "insert observer for registered agent")
}

func TestRoleExclusivityClientGrantThenAgentRowRefused(t *testing.T) {
	_, pool := integrationStore(t)
	principal := insertTestPrincipal(t, pool, KindHuman)
	repo := "repo-" + mustID(t)

	if err := insertTestGrant(pool, principal, repo, "operator", ""); err != nil {
		t.Fatalf("insert operator: %v", err)
	}
	err := insertTestAgent(t, pool, principal)
	assertCheckViolation(t, err, "insert agent row for client principal")
}

func TestRoleExclusivitySameClassGrantsAndAgentMachineGrantSucceed(t *testing.T) {
	_, pool := integrationStore(t)
	clientP := insertTestPrincipal(t, pool, KindHuman)
	repo1 := "repo-" + mustID(t)
	repo2 := "repo-" + mustID(t)

	if err := insertTestGrant(pool, clientP, repo1, "observer", ""); err != nil {
		t.Fatalf("insert observer: %v", err)
	}
	if err := insertTestGrant(pool, clientP, repo2, "submitter", ""); err != nil {
		t.Fatalf("insert submitter: %v", err)
	}

	agentP := insertTestPrincipal(t, pool, KindAgent)
	if err := insertTestGrant(pool, agentP, repo1, "agent_executor", ""); err != nil {
		t.Fatalf("insert agent_executor: %v", err)
	}
	if err := insertTestAgent(t, pool, agentP); err != nil {
		t.Fatalf("insert agent row: %v", err)
	}
}

func TestRoleExclusivityUpdateGrantToOppositeClassRefused(t *testing.T) {
	_, pool := integrationStore(t)
	principal := insertTestPrincipal(t, pool, KindHuman)
	repo1 := "repo-" + mustID(t)
	repo2 := "repo-" + mustID(t)

	if err := insertTestGrant(pool, principal, repo1, "observer", ""); err != nil {
		t.Fatalf("insert observer: %v", err)
	}
	if err := insertTestGrant(pool, principal, repo2, "submitter", ""); err != nil {
		t.Fatalf("insert submitter: %v", err)
	}

	_, err := pool.Exec(context.Background(), `UPDATE api_grants
		SET role = 'agent_executor'
		WHERE principal_id = $1 AND repository = $2`, principal, repo2)
	assertCheckViolation(t, err, "update submitter to agent_executor with other client grant")
}
