// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// shadow_compare.go grades a pairing of one task outcome against one Actions
// job, and says plainly that the pairing is the caller's statement rather than
// this package's inference. Nothing in the tree records which Actions job
// covers which catalog task, so until something states it there is no way to
// assemble the pairings a comparison is made from.
//
// This file is that statement and the assembly around it. A correspondence is
// a reviewed map from catalog task to workflow job, checked against the
// catalog it claims to cover, and Collect turns it plus the two sides' raw
// outcomes into the observation set CompareShadowRun grades.
//
// The correspondence is data an operator declares, not a constant here,
// because the workflow's job names are the workflow's to choose and they
// change without ra8ci. What is fixed here is what a usable correspondence
// looks like and what happens to an outcome it does not cover.

var (
	// ErrShadowCorrespondenceInvalid is returned for a correspondence that
	// cannot be used: no pairs at all, a task name outside the catalog's
	// rule, a task the catalog does not carry, an unusable job name.
	ErrShadowCorrespondenceInvalid = errors.New("invalid shadow task correspondence")
	// ErrShadowCorrespondenceAmbiguous is returned when one Actions job is
	// named as covering two catalog tasks. A job reports one conclusion,
	// so a failure under it cannot be attributed to either task, and
	// grading both against it would report a conflict for a task that may
	// well have passed.
	ErrShadowCorrespondenceAmbiguous = errors.New("shadow correspondence gives one Actions job two tasks")
)

// ShadowCorrespondence states which Actions workflow job covers which catalog
// task. It is immutable after construction.
type ShadowCorrespondence struct {
	jobs  map[string]string
	tasks []string
}

// NewShadowCorrespondence validates a declared correspondence against the
// catalog task names it claims to cover.
//
// knownTasks is the catalog's own name list. It is required, not optional: a
// correspondence checked against nothing is unchecked, and a pair naming a
// task no reviewed definition carries would publish no check run and compare
// against nothing, which is a deployment mistake worth catching before a
// shadow run rather than after one.
func NewShadowCorrespondence(pairs map[string]string, knownTasks []string) (*ShadowCorrespondence, error) {
	if len(pairs) == 0 {
		return nil, fmt.Errorf("%w: no pairs", ErrShadowCorrespondenceInvalid)
	}
	if len(knownTasks) == 0 {
		return nil, fmt.Errorf("%w: no catalog task names to check against", ErrShadowCorrespondenceInvalid)
	}
	known := make(map[string]bool, len(knownTasks))
	for _, name := range knownTasks {
		known[name] = true
	}
	correspondence := &ShadowCorrespondence{
		jobs:  make(map[string]string, len(pairs)),
		tasks: make([]string, 0, len(pairs)),
	}
	covered := make(map[string]string, len(pairs))
	for task, job := range pairs {
		if !validCheckRunTask(task) {
			return nil, fmt.Errorf("%w: task %q", ErrShadowCorrespondenceInvalid, task)
		}
		if !known[task] {
			return nil, fmt.Errorf("%w: catalog carries no task %q", ErrShadowCorrespondenceInvalid, task)
		}
		if !validActionsJobName(job) {
			return nil, fmt.Errorf("%w: Actions job %q for task %q", ErrShadowCorrespondenceInvalid, job, task)
		}
		if other, taken := covered[job]; taken {
			return nil, fmt.Errorf("%w: job %q covers %q and %q",
				ErrShadowCorrespondenceAmbiguous, job, other, task)
		}
		covered[job] = task
		correspondence.jobs[task] = job
		correspondence.tasks = append(correspondence.tasks, task)
	}
	sort.Strings(correspondence.tasks)
	return correspondence, nil
}

// Job returns the Actions job declared to cover a task.
func (c *ShadowCorrespondence) Job(task string) (string, bool) {
	job, ok := c.jobs[task]
	return job, ok
}

// Tasks returns the covered catalog task names in order.
func (c *ShadowCorrespondence) Tasks() []string {
	tasks := make([]string, len(c.tasks))
	copy(tasks, c.tasks)
	return tasks
}

// validActionsJobName states what a usable job name is. The bound is the one
// internal/demand applies to Event.JobName; the rest refuses a name that would
// read as a different job than the workflow runs: surrounding space that does
// not survive a round trip, and control characters that would break the report
// a person reads the comparison from.
func validActionsJobName(value string) bool {
	if value == "" || len(value) > maxActionsJobName {
		return false
	}
	if strings.TrimSpace(value) != value {
		return false
	}
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return false
		}
	}
	return true
}
