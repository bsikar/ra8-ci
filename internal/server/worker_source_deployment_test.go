package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadWorkerSourceCommits(t *testing.T) {
	commit := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name            string
		value           string
		present, enable bool
		invalid         bool
	}{
		{name: "legacy deployment"},
		{name: "deny all", value: "worker_source_commits: {}\n", present: true},
		{name: "approved commit", value: "worker_source_commits:\n  example/ci: [" + commit + "]\n", present: true, enable: true},
		{name: "null", value: "worker_source_commits: null\n", invalid: true},
		{name: "invalid commit", value: "worker_source_commits:\n  example/ci: [main]\n", invalid: true},
		{name: "wildcard repository", value: "worker_source_commits:\n  'example/*': [" + commit + "]\n", invalid: true},
		{name: "duplicate commit", value: "worker_source_commits:\n  example/ci: [" + commit + ", " + commit + "]\n", invalid: true},
		{name: "empty list", value: "worker_source_commits:\n  example/ci: []\n", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "deployment.yml")
			if err := os.WriteFile(path, []byte("version: 1\nboard_repositories: {}\n"+tc.value), 0o600); err != nil {
				t.Fatal(err)
			}
			deployment, err := LoadDeployment(path)
			if (err != nil) != tc.invalid {
				t.Fatalf("LoadDeployment error = %v, want invalid = %t", err, tc.invalid)
			}
			sources := deployment.workerSources
			if (sources != nil) != tc.present || (sources != nil && sources.Enabled()) != tc.enable {
				t.Fatalf("worker source policy present = %t, enabled = %t", sources != nil, sources != nil && sources.Enabled())
			}
		})
	}
}
