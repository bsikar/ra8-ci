// SPDX-License-Identifier: MIT

package cli

import (
	"encoding/json"
	"testing"

	"benchci/internal/github"
)

func TestControllerPolicyKeepsJobsWithTheirTrigger(t *testing.T) {
	var cfg controllerPolicyCfg
	err := json.Unmarshal([]byte(`{
		"repository":"firmware",
		"labels":["linux"],
		"workflow_rules":[
			{"workflow_ref":"example/firmware/.github/workflows/ci.yml@refs/heads/dev","events":["pull_request"],"job_names":["PR gate"]},
			{"workflow_ref":"example/firmware/.github/workflows/ci.yml@refs/heads/main","events":["push"],"job_names":["Main build"]}
		]
	}`), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := cfg.newPolicy("example")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, repo, branch, event, job string
		allowed                        bool
	}{
		{"dev PR", "firmware", "dev", "pull_request", "PR gate", true},
		{"main push", "firmware", "main", "push", "Main build", true},
		{"dev push", "firmware", "dev", "push", "Main build", false},
		{"main PR", "firmware", "main", "pull_request", "PR gate", false},
		{"wrong job", "firmware", "dev", "pull_request", "Main build", false},
		{"wrong repository", "emulator", "dev", "pull_request", "PR gate", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			job := github.Job{
				Owner: "example", Repository: tt.repo, WorkflowRunID: 1, JobID: "1",
				WorkflowRef: "example/" + tt.repo + "/.github/workflows/ci.yml@refs/heads/" + tt.branch,
				EventName:   tt.event, DisplayName: tt.job, Labels: []string{"linux"},
			}
			if err := policy.Allow(t.Context(), job); (err == nil) != tt.allowed {
				t.Fatalf("Allow returned %v, want allowed=%t", err, tt.allowed)
			}
		})
	}
	cfg.Events = []string{"push"}
	if _, err := cfg.newPolicy("example"); err == nil {
		t.Fatal("mixed workflow rules and legacy events were accepted")
	}
}

func TestControllerPolicyAcceptsLegacyAllowlists(t *testing.T) {
	const ref = "example/sandbox/.github/workflows/acceptance.yml@refs/heads/main"
	cfg := controllerPolicyCfg{
		Repository: "sandbox", WorkflowRefs: []string{ref},
		Events: []string{"workflow_dispatch"}, JobNames: []string{"Smoke"},
		Labels: []string{"linux"},
	}
	policy, err := cfg.newPolicy("example")
	if err != nil {
		t.Fatal(err)
	}
	job := github.Job{
		Owner: "example", Repository: "sandbox", WorkflowRef: ref, WorkflowRunID: 1,
		JobID: "1", EventName: "workflow_dispatch", DisplayName: "Smoke", Labels: []string{"linux"},
	}
	if err := policy.Allow(t.Context(), job); err != nil {
		t.Fatal(err)
	}
}
