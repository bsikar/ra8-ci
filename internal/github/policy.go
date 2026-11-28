package github

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/actions/scaleset"
)

// WorkflowRule lists the events and job names admitted for one full workflow ref.
type WorkflowRule struct {
	WorkflowRef string   `json:"workflow_ref"`
	Events      []string `json:"events"`
	JobNames    []string `json:"job_names"`
}

type workflowTrigger struct {
	ref   string
	event string
}

// Policy limits scale-set jobs to a repository, workflow triggers, and dedicated
// labels. GitHub workflow policy must still restrict who can push to trusted refs.
type Policy struct {
	owner      string
	repository string
	jobs       map[workflowTrigger]map[string]struct{}
	labels     map[string]struct{}
}

// NewPolicy applies the same events and jobs to every trusted workflow ref.
func NewPolicy(owner, repository string, workflowRefs, events, jobNames, labels []string) (*Policy, error) {
	rules := make([]WorkflowRule, 0, len(workflowRefs))
	for _, ref := range workflowRefs {
		rules = append(rules, WorkflowRule{WorkflowRef: ref, Events: events, JobNames: jobNames})
	}
	return NewWorkflowPolicy(owner, repository, rules, labels)
}

// NewWorkflowPolicy binds each job allowlist to its workflow ref and event.
func NewWorkflowPolicy(owner, repository string, rules []WorkflowRule, labels []string) (*Policy, error) {
	if owner == "" || repository == "" || strings.ContainsAny(owner+repository, "/@ \t\r\n") {
		return nil, errors.New("github policy needs a single owner and repository")
	}
	if len(rules) == 0 || len(labels) == 0 {
		return nil, errors.New("github policy requires workflow rules and runner labels")
	}
	p := &Policy{
		owner: owner, repository: repository,
		jobs: make(map[workflowTrigger]map[string]struct{}), labels: make(map[string]struct{}),
	}
	for _, rule := range rules {
		ref := rule.WorkflowRef
		if !strings.HasPrefix(ref, owner+"/"+repository+"/.github/workflows/") || !strings.Contains(ref, "@refs/heads/") || strings.ContainsAny(ref, " \t\r\n") {
			return nil, fmt.Errorf("invalid trusted workflow reference %q", ref)
		}
		if len(rule.Events) == 0 || len(rule.JobNames) == 0 {
			return nil, fmt.Errorf("workflow rule for %q requires events and job names", ref)
		}
		for _, name := range rule.JobNames {
			if name == "" || len(name) > 256 || strings.TrimSpace(name) != name || strings.ContainsAny(name, "\r\n\x00") {
				return nil, fmt.Errorf("invalid job name %q", name)
			}
		}
		for _, event := range rule.Events {
			if event == "" || strings.ContainsAny(event, " \t\r\n") {
				return nil, fmt.Errorf("invalid event %q", event)
			}
			key := workflowTrigger{ref: ref, event: event}
			if p.jobs[key] == nil {
				p.jobs[key] = make(map[string]struct{})
			}
			for _, name := range rule.JobNames {
				p.jobs[key][name] = struct{}{}
			}
		}
	}
	for _, label := range labels {
		if label == "" || strings.ContainsAny(label, " \t\r\n") {
			return nil, fmt.Errorf("invalid runner label %q", label)
		}
		p.labels[label] = struct{}{}
	}
	return p, nil
}

// Allow rejects an incomplete or untrusted job before it is acknowledged or
// acquired. It does not execute any command derived from the message.
func (p *Policy) Allow(_ context.Context, job Job) error {
	if p == nil {
		return errors.New("missing github policy")
	}
	if job.Owner != p.owner || job.Repository != p.repository || !validRunnerRequestID(job) || job.JobID == "" || job.WorkflowRunID <= 0 {
		return errors.New("github job identity does not match trusted repository")
	}
	jobs, ok := p.jobs[workflowTrigger{ref: job.WorkflowRef, event: job.EventName}]
	if !ok {
		return fmt.Errorf("untrusted workflow ref %q for event %q", job.WorkflowRef, job.EventName)
	}
	if _, ok := jobs[job.DisplayName]; !ok {
		return fmt.Errorf("untrusted github job name %q for workflow ref %q and event %q", job.DisplayName, job.WorkflowRef, job.EventName)
	}
	if len(job.Labels) == 0 {
		return errors.New("github job has no runner label")
	}
	for _, label := range job.Labels {
		if _, ok := p.labels[label]; !ok {
			return fmt.Errorf("untrusted runner label %q", label)
		}
	}
	return nil
}

// validRunnerRequestID requires a positive pool request identifier on
// JobAvailable messages before calling AcquireJobs, while permitting 0 on
// direct assignments and subsequent lifecycle transitions.
func validRunnerRequestID(job Job) bool {
	if job.Kind == scaleset.MessageTypeJobAvailable {
		return job.RunnerRequestID > 0
	}
	return job.RunnerRequestID >= 0
}
