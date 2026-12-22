// SPDX-License-Identifier: MIT

package migrations

import (
	"io/fs"
	"strings"
	"testing"
)

func TestRuntimeSchemaVersionMatchesEmbeddedMigrations(t *testing.T) {
	files, err := fs.Glob(sqlFiles, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != CurrentVersion() {
		t.Fatalf("embedded migrations = %d, runtime schema version = %d", len(files), CurrentVersion())
	}
}

func TestMigration0038PartialJobUniqueIndexes(t *testing.T) {
	raw, err := sqlFiles.ReadFile("0038_runner_vms_partial_job_unique.sql")
	if err != nil {
		t.Fatalf("read 0038 migration: %v", err)
	}
	sql := string(raw)
	for _, want := range []string{
		"DROP CONSTRAINT IF EXISTS runner_vms_repo_scale_set_attempt_job_key",
		"CREATE UNIQUE INDEX runner_vms_repo_scale_set_attempt_job_key",
		"(repository, scale_set_id, workflow_run_id, workflow_attempt, job_id)",
		"DROP INDEX IF EXISTS runner_vms_one_job_idx",
		"CREATE UNIQUE INDEX runner_vms_one_job_idx",
		"(repository, scale_set_id, job_id)",
		"WHERE state <> 'released'",
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("0038 migration missing %q:\n%s", want, sql)
		}
	}
}
