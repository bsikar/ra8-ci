// SPDX-License-Identifier: MIT

package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDeploymentBoardRepositories(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"scope", "version: 1\nboard_repositories:\n  bench-a: example/firmware\n", true},
		{"target", "version: 1\nboard_repositories: {bench-a: example/firmware}\ntargets: {bench-a: {emulator_target: example-board, probe_serial: EXAMPLE-001}}\n", true},
		{"unbound target", "version: 1\nboard_repositories: {}\ntargets: {bench-a: {emulator_target: example-board, probe_serial: EXAMPLE-001}}\n", false},
		{"missing probe", "version: 1\nboard_repositories: {bench-a: example/firmware}\ntargets: {bench-a: {emulator_target: example-board}}\n", false},
		{"duplicate probe", "version: 1\nboard_repositories: {bench-a: example/firmware, bench-b: example/firmware}\ntargets: {bench-a: {emulator_target: example-board, probe_serial: EXAMPLE-001}, bench-b: {emulator_target: example-board, probe_serial: example-001}}\n", false},
		{"disabled", "version: 1\nboard_repositories: {}\n", true},
		{"unknown key", "version: 1\nboard_repositoriez: {}\n", false},
		{"version missing", "board_repositories: {}\n", false},
		{"duplicate board", "version: 1\nboard_repositories:\n  bench-a: example/one\n  bench-a: example/two\n", false},
		{"bad repository", "version: 1\nboard_repositories: {bench-a: ../firmware}\n", false},
		{"extra document", "version: 1\nboard_repositories: {}\n---\nnull\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "deployment.yaml")
			if err := os.WriteFile(file, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := LoadBoardRepositories(file)
			if (err == nil) != tc.valid {
				t.Fatalf("load error = %v, want valid = %t", err, tc.valid)
			}
			if tc.name == "scope" && got["bench-a"] != "example/firmware" {
				t.Fatal("repository scope changed during parsing")
			}
			if tc.name == "disabled" && got == nil {
				t.Fatal("explicit empty declaration was not preserved")
			}
		})
	}
}

func TestBoardRoutesUseOnlyTheDeclaredRepository(t *testing.T) {
	f := &fakeBoardStore{}
	mux := http.NewServeMux()
	repos := map[string]string{"bench-a": "example/firmware-a", "bench-b": "example/firmware-b"}
	if err := RegisterBoardRoutes(mux, f, nil, "example/legacy", BoardPolicy{Repositories: repos}); err != nil {
		t.Fatal(err)
	}
	repos["bench-a"] = "example/changed"
	for _, id := range []string{"bench-a", "bench-b", "unknown"} {
		f.repo = ""
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, boardTestRequest("GET", "/v1/boards/"+id, ""))
		switch id {
		case "bench-a", "bench-b":
			if response.Code != http.StatusOK || f.repo != "example/firmware-"+id[len(id)-1:] {
				t.Fatalf("%s got status %d and repository %q", id, response.Code, f.repo)
			}
		default:
			if response.Code != http.StatusNotFound || f.repo != "" || f.reads != 2 || f.audits != 1 {
				t.Fatal("unconfigured board reached the legacy repository or was not audited")
			}
		}
	}
}
