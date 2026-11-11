//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/actions/scaleset"
	"github.com/bsikar/ra8ci/internal/store"
	"github.com/bsikar/ra8ci/migrations"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openGitHubIntegrationStore(t *testing.T) (*store.Store, *pgxpool.Pool) {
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
	configureGitHubRuntimeRole(t, ctx, owner)
	runtimeURL, err := url.Parse(dsn)
	if err != nil {
		owner.Close()
		t.Fatal(err)
	}
	runtimeURL.User = url.UserPassword("ra8ci_github_runtime_test", "ra8ci_github_runtime_test_only")
	st, err := store.Open(ctx, runtimeURL.String())
	if err != nil {
		owner.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close(); owner.Close() })
	return st, owner
}

func configureGitHubRuntimeRole(t *testing.T, ctx context.Context, owner *pgxpool.Pool) {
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
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='ra8ci_github_runtime_test') THEN
			CREATE ROLE ra8ci_github_runtime_test LOGIN PASSWORD 'ra8ci_github_runtime_test_only';
		END IF;
	END $$`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `GRANT CONNECT ON DATABASE ra8ci_test TO ra8ci_github_runtime_test;
		GRANT USAGE ON SCHEMA public TO ra8ci_github_runtime_test;
		GRANT SELECT,INSERT,UPDATE ON ALL TABLES IN SCHEMA public TO ra8ci_github_runtime_test;
		REVOKE INSERT,UPDATE,DELETE,TRUNCATE ON api_principals,api_grants,agents,
			board_fixture_profiles,schema_migrations FROM ra8ci_github_runtime_test;
		REVOKE DELETE,TRUNCATE ON runner_vms,runner_vm_operations FROM ra8ci_github_runtime_test;
		REVOKE UPDATE ON audit,board_events,run_events,local_runs,local_run_steps,hil_observations FROM ra8ci_github_runtime_test`)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationGitHubInboxRestartReplaysPersistedRow(t *testing.T) {
	st, owner := openGitHubIntegrationStore(t)
	scaleSetID := int(time.Now().UnixNano()%1_000_000_000) + 10_000
	firstInbox, err := NewStoreInbox(st, scaleSetID)
	if err != nil {
		t.Fatal(err)
	}
	upstream := testClient()
	sessionID := upstream.Session().SessionID.String()
	guarded, err := NewGuardedClient(upstream, firstInbox, scaleSetID)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := guarded.GetMessage(context.Background(), 0, 2)
	if err != nil || msg == nil {
		t.Fatalf("GetMessage = %+v, %v", msg, err)
	}
	if err := guarded.DeleteMessage(context.Background(), msg.MessageID); err != nil {
		t.Fatalf("DeleteMessage = %v", err)
	}

	resumedInbox, err := NewStoreInbox(st, scaleSetID)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resumedClient := &stopOnPollClient{
		session: scaleset.RunnerScaleSetSession{
			SessionID:  uuid.New(),
			Statistics: &scaleset.RunnerScaleSetStatistic{TotalIdleRunners: 1},
		},
		cancel: cancel,
	}
	handler := &restartOrderHandler{polls: &resumedClient.polls}
	controller, err := NewController(resumedClient, resumedInbox, handler, testAdmission{}, scaleSetID, 2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
	assertInboxRowAndAudit(t, owner, scaleSetID, sessionID)
}

func assertInboxRowAndAudit(t *testing.T, owner *pgxpool.Pool, scaleSetID int, sessionID string) {
	t.Helper()
	var processedAt *time.Time
	target := strconv.Itoa(scaleSetID) + "/" + sessionID + "/7"
	if err := owner.QueryRow(context.Background(),
		`SELECT processed_at FROM github_scaleset_inbox WHERE scale_set_id = $1 AND session_id = $2 AND message_id = '7'`,
		strconv.Itoa(scaleSetID), sessionID).Scan(&processedAt); err != nil || processedAt == nil {
		t.Fatalf("processed_at = %v, err = %v", processedAt, err)
	}
	var auditCount int
	if err := owner.QueryRow(context.Background(),
		`SELECT count(*) FROM audit WHERE target_id = $1 AND action IN ('github.message.received', 'github.message.processed')`,
		target).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("audit count for %s = %d, err = %v", target, auditCount, err)
	}
}
