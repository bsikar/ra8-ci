// SPDX-License-Identifier: MIT

package migrations

import (
	"io/fs"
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
