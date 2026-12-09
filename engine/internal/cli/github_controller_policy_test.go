// SPDX-License-Identifier: MIT

package cli

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/github"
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

func TestControllerPolicyBranchRoutingRA8(t *testing.T) {
	t.Run("example-firmware", func(t *testing.T) {
		var cfg controllerPolicyCfg
		err := json.Unmarshal([]byte(`{
			"repository":"example-firmware",
			"labels":["ra8-ci-linux"],
			"workflow_rules":[
				{"workflow_ref":"example-org/example-firmware/.github/workflows/ci.yml@refs/heads/dev","events":["pull_request","push","workflow_dispatch"],"job_names":["regen-drift","firmware-pr","eil-ek-ra8d2","eil-fpb-ra8e1","eil-fpb-ra4t1"]},
				{"workflow_ref":"example-org/example-firmware/.github/workflows/ci.yml@refs/heads/main","events":["push","workflow_dispatch"],"job_names":["firmware-main","eil-ek-ra8d2","eil-fpb-ra8e1","eil-fpb-ra4t1","hil-ek-ra8d2","hil-fpb-ra8e1","hil-fpb-ra4t1"]}
			]
		}`), &cfg)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := cfg.newPolicy("example-org")
		if err != nil {
			t.Fatal(err)
		}
		for _, tt := range []struct {
			name, branch, event, job string
			allowed                  bool
		}{
			{"dev PR regen-drift", "dev", "pull_request", "regen-drift", true},
			{"dev PR firmware-pr", "dev", "pull_request", "firmware-pr", true},
			{"dev PR eil-ek-ra8d2", "dev", "pull_request", "eil-ek-ra8d2", true},
			{"dev push eil-fpb-ra8e1", "dev", "push", "eil-fpb-ra8e1", true},
			{"dev dispatch eil-fpb-ra4t1", "dev", "workflow_dispatch", "eil-fpb-ra4t1", true},
			{"dev PR refuses hil", "dev", "pull_request", "hil-ek-ra8d2", false},
			{"dev push refuses hil", "dev", "push", "hil-ek-ra8d2", false},
			{"main push firmware-main", "main", "push", "firmware-main", true},
			{"main push eil-ek-ra8d2", "main", "push", "eil-ek-ra8d2", true},
			{"main push hil-ek-ra8d2", "main", "push", "hil-ek-ra8d2", true},
			{"main dispatch hil-fpb-ra8e1", "main", "workflow_dispatch", "hil-fpb-ra8e1", true},
			{"main push hil-fpb-ra4t1", "main", "push", "hil-fpb-ra4t1", true},
			{"main refuses pull_request", "main", "pull_request", "hil-ek-ra8d2", false},
		} {
			t.Run(tt.name, func(t *testing.T) {
				job := github.Job{
					Owner: "example-org", Repository: "example-firmware", WorkflowRunID: 1, JobID: "1",
					WorkflowRef: "example-org/example-firmware/.github/workflows/ci.yml@refs/heads/" + tt.branch,
					EventName:   tt.event, DisplayName: tt.job, Labels: []string{"ra8-ci-linux"},
				}
				if err := policy.Allow(t.Context(), job); (err == nil) != tt.allowed {
					t.Fatalf("Allow(%s) returned %v, want allowed=%t", tt.name, err, tt.allowed)
				}
			})
		}
	})

	t.Run("example-emulator", func(t *testing.T) {
		var cfg controllerPolicyCfg
		err := json.Unmarshal([]byte(`{
			"repository":"example-emulator",
			"labels":["ra8-ci-linux","ra8-ci-windows"],
			"workflow_rules":[
				{"workflow_ref":"example-org/example-emulator/.github/workflows/ci.yml@refs/heads/main","events":["pull_request","push","workflow_dispatch"],"job_names":["suites","windows-sr2","lint","public-clients","provisioning"]}
			]
		}`), &cfg)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := cfg.newPolicy("example-org")
		if err != nil {
			t.Fatal(err)
		}
		for _, tt := range []struct {
			name, branch, event, job, label string
			allowed                         bool
		}{
			{"main push suites linux", "main", "push", "suites", "ra8-ci-linux", true},
			{"main PR suites linux", "main", "pull_request", "suites", "ra8-ci-linux", true},
			{"main push windows-sr2 win", "main", "push", "windows-sr2", "ra8-ci-windows", true},
			{"main PR windows-sr2 win", "main", "pull_request", "windows-sr2", "ra8-ci-windows", true},
			{"main push lint linux", "main", "push", "lint", "ra8-ci-linux", true},
			{"main push public-clients win", "main", "push", "public-clients", "ra8-ci-windows", true},
			{"main dispatch provisioning linux", "main", "workflow_dispatch", "provisioning", "ra8-ci-linux", true},
			{"dev ref rejected", "dev", "push", "suites", "ra8-ci-linux", false},
		} {
			t.Run(tt.name, func(t *testing.T) {
				job := github.Job{
					Owner: "example-org", Repository: "example-emulator", WorkflowRunID: 1, JobID: "1",
					WorkflowRef: "example-org/example-emulator/.github/workflows/ci.yml@refs/heads/" + tt.branch,
					EventName:   tt.event, DisplayName: tt.job, Labels: []string{tt.label},
				}
				if err := policy.Allow(t.Context(), job); (err == nil) != tt.allowed {
					t.Fatalf("Allow(%s) returned %v, want allowed=%t", tt.name, err, tt.allowed)
				}
			})
		}
	})
}

func TestControllerPolicyPullRequestMergeRefs(t *testing.T) {
	var cfg controllerPolicyCfg
	err := json.Unmarshal([]byte(`{
		"repository":"example-firmware",
		"labels":["ra8-ci-linux"],
		"workflow_rules":[
			{"workflow_ref":"example-org/example-firmware/.github/workflows/ci.yml@refs/heads/dev","events":["pull_request"],"job_names":["regen-drift"]},
			{"workflow_ref":"example-org/example-firmware/.github/workflows/ci.yml@refs/heads/main","events":["push"],"job_names":["build-cross"]}
		]
	}`), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	prJob := github.Job{
		Owner: "example-org", Repository: "example-firmware", WorkflowRunID: 10, JobID: "1",
		WorkflowRef: "example-org/example-firmware/.github/workflows/ci.yml@refs/pull/4321/merge",
		EventName:   "pull_request", DisplayName: "regen-drift", Labels: []string{"ra8-ci-linux"},
	}

	nilPolicy, err := cfg.newPolicy("example-org")
	if err != nil {
		t.Fatal(err)
	}
	if err := nilPolicy.Allow(t.Context(), prJob); err == nil {
		t.Fatal("expected nil PR base resolver to fail closed")
	}

	for _, tt := range []struct {
		name    string
		base    string
		jobName string
		allowed bool
	}{
		{"allowed base dev", "dev", "regen-drift", true},
		{"disallowed base main", "main", "regen-drift", false},
		{"wrong job for PR", "dev", "build-cross", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, err := cfg.newPolicy("example-org")
			if err != nil {
				t.Fatal(err)
			}
			p.SetPullRequestBaseResolver(func(_ context.Context, _ github.Job) (string, error) {
				return tt.base, nil
			})
			job := prJob
			job.DisplayName = tt.jobName
			if err := p.Allow(t.Context(), job); (err == nil) != tt.allowed {
				t.Fatalf("Allow() error=%v allowed=%t want=%t", err, err == nil, tt.allowed)
			}
		})
	}
}
