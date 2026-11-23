package github

import (
	"context"
	"testing"

	"github.com/actions/scaleset"
)

func TestPolicyAllowsOnlyTrustedWorkflowAndEvent(t *testing.T) {
	ref := "fixture-owner/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev"
	policy, err := NewPolicy("fixture-owner", "ra8-firmware", []string{ref}, []string{"push"}, []string{"CI / test-go"}, []string{"ra8ci-linux"})
	if err != nil {
		t.Fatal(err)
	}
	job := Job{Kind: scaleset.MessageTypeJobAvailable, Owner: "fixture-owner", Repository: "ra8-firmware", RunnerRequestID: 1, JobID: "9", WorkflowRunID: 10, WorkflowRef: ref, EventName: "push", DisplayName: "CI / test-go", Labels: []string{"ra8ci-linux"}}
	if err := policy.Allow(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(*Job)
	}{
		{"fork", func(j *Job) { j.Owner = "attacker" }},
		{"branch", func(j *Job) { j.WorkflowRef = "fixture-owner/ra8-firmware/.github/workflows/ci.yml@refs/heads/feature" }},
		{"pull request", func(j *Job) { j.EventName = "pull_request" }},
		{"unapproved job name", func(j *Job) { j.DisplayName = "arbitrary privileged job" }},
		{"missing job name", func(j *Job) { j.DisplayName = "" }},
		{"label", func(j *Job) { j.Labels = []string{"ra8ci-windows"} }},
		{"missing run", func(j *Job) { j.WorkflowRunID = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			candidate := job
			tc.mutate(&candidate)
			if err := policy.Allow(context.Background(), candidate); err == nil {
				t.Fatal("untrusted job accepted")
			}
		})
	}
}

func TestPolicyRejectsPrefixInsteadOfExactRef(t *testing.T) {
	if _, err := NewPolicy("fixture-owner", "ra8-firmware", []string{"fixture-owner/ra8-firmware/.github/workflows/ci.yml"}, []string{"push"}, []string{"CI / test-go"}, []string{"ra8ci-linux"}); err == nil {
		t.Fatal("workflow prefix accepted")
	}
}

func TestPolicyRequiresJobNameAllowlist(t *testing.T) {
	ref := "fixture-owner/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev"
	if _, err := NewPolicy("fixture-owner", "ra8-firmware", []string{ref}, []string{"push"}, nil, []string{"ra8ci-linux"}); err == nil {
		t.Fatal("empty job-name allowlist accepted")
	}
	for _, name := range []string{"", " leading", "trailing ", "line\nbreak"} {
		if _, err := NewPolicy("fixture-owner", "ra8-firmware", []string{ref}, []string{"push"}, []string{name}, []string{"ra8ci-linux"}); err == nil {
			t.Fatalf("invalid job name %q accepted", name)
		}
	}
}

func TestPolicyAdmitsDirectAssignmentZeroRunnerRequestIDExceptAvailable(t *testing.T) {
	ref := "fixture-owner/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev"
	policy, err := NewPolicy("fixture-owner", "ra8-firmware", []string{ref}, []string{"push"}, []string{"CI / test-go"}, []string{"ra8ci-linux"})
	if err != nil {
		t.Fatal(err)
	}
	base := Job{
		Owner: "fixture-owner", Repository: "ra8-firmware", RunnerRequestID: 0,
		JobID: "job-1", WorkflowRunID: 10, WorkflowRef: ref,
		EventName: "push", DisplayName: "CI / test-go", Labels: []string{"ra8ci-linux"},
	}
	for _, kind := range []scaleset.MessageType{
		scaleset.MessageTypeJobAssigned,
		scaleset.MessageTypeJobStarted,
		scaleset.MessageTypeJobCompleted,
	} {
		job := base
		job.Kind = kind
		if err := policy.Allow(context.Background(), job); err != nil {
			t.Fatalf("%s with RunnerRequestID=0 was refused: %v", kind, err)
		}
	}
	avail := base
	avail.Kind = scaleset.MessageTypeJobAvailable
	if err := policy.Allow(context.Background(), avail); err == nil {
		t.Fatal("JobAvailable with RunnerRequestID=0 was admitted")
	}
	for _, kind := range []scaleset.MessageType{
		scaleset.MessageTypeJobAvailable,
		scaleset.MessageTypeJobAssigned,
		scaleset.MessageTypeJobStarted,
		scaleset.MessageTypeJobCompleted,
	} {
		bad := base
		bad.Kind = kind
		bad.RunnerRequestID = -1
		if err := policy.Allow(context.Background(), bad); err == nil {
			t.Fatalf("%s with RunnerRequestID=-1 was admitted", kind)
		}
	}
}
