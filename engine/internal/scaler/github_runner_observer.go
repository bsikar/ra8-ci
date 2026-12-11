// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type runnerAdmin interface {
	RunnerByID(context.Context, int) (github.RunnerIdentity, bool, error)
	RemoveRunner(context.Context, int) error
}

// GitHubRunnerObserver uses the durable terminal job event as proof that the
// runner has no active job, then independently deregisters and verifies its
// absence through GitHub's scale-set-scoped runner administration API.
type GitHubRunnerObserver struct {
	scaleSetID    int64
	instanceNames map[string]string
	runnerNames   map[string]string
	admin         runnerAdmin
}

func NewGitHubRunnerObserver(scaleSetID int64, instanceNames, runnerNames map[string]string, admin runnerAdmin) (*GitHubRunnerObserver, error) {
	if scaleSetID <= 0 || len(instanceNames) == 0 || admin == nil {
		return nil, errors.New("GitHub runner observer requires a positive scale-set ID, approved instance names and admin client")
	}
	return &GitHubRunnerObserver{
		scaleSetID:    scaleSetID,
		instanceNames: maps.Clone(instanceNames),
		runnerNames:   maps.Clone(runnerNames),
		admin:         admin,
	}, nil
}

func (o *GitHubRunnerObserver) expectedRunnerName(instanceID string) string {
	if name := o.runnerNames[instanceID]; name != "" {
		return name
	}
	return "runner-" + instanceID
}

func (o *GitHubRunnerObserver) Registered(ctx context.Context, vm store.RunnerVM, job github.Job) (RunnerObservation, error) {
	if o == nil || o.admin == nil || ctx == nil || ctx.Err() != nil ||
		vm.ScaleSetID != o.scaleSetID || vm.Name == "" ||
		vm.State != "running" || vm.Generation <= 0 || vm.UnknownOutcome || vm.CleanupRequested ||
		!store.ValidID(vm.ID) || vm.Name != o.instanceNames[vm.InstanceID] {
		return RunnerObservation{}, errors.New("invalid or mismatched runner registration observation")
	}
	if !provesRunnerStarted(job) {
		return RunnerObservation{}, errors.New("registration evidence requires a job-started event")
	}
	fullRepo := jobFullRepository(job)
	if job.JobID == "" || job.JobID != vm.JobID || !compatibleRunnerRequestID(vm.RunnerRequestID, job.RunnerRequestID) ||
		job.WorkflowRunID <= 0 || job.WorkflowRunID != vm.WorkflowRunID || fullRepo == "" ||
		fullRepo != vm.Repository || job.WorkflowRef == "" || job.WorkflowRef != vm.WorkflowRef {
		return RunnerObservation{}, errors.New("GitHub job does not match the durable VM reservation")
	}
	expectedName := o.expectedRunnerName(vm.InstanceID)
	if job.RunnerID <= 0 || job.RunnerName != expectedName {
		return RunnerObservation{}, errors.New("GitHub job runner does not match the reserved VM identity")
	}
	identity, exists, err := o.admin.RunnerByID(ctx, job.RunnerID)
	if err != nil {
		return RunnerObservation{}, fmt.Errorf("query GitHub runner registration: %w", err)
	}
	if !exists {
		return RunnerObservation{}, errors.New("GitHub runner is not independently registered")
	}
	if identity.ID != job.RunnerID || identity.Name != expectedName {
		return RunnerObservation{}, errors.New("GitHub runner registration differs from the reserved VM identity")
	}
	evidenceID, err := store.NewID()
	if err != nil {
		return RunnerObservation{}, errors.New("create runner registration evidence ID")
	}
	return RunnerObservation{RunnerID: int64(identity.ID), RunnerName: identity.Name,
		EvidenceID: evidenceID, ObservedAt: time.Now().UTC()}, nil
}

func (o *GitHubRunnerObserver) DrainAndDeregister(ctx context.Context, vm store.RunnerVM, job github.Job) (RunnerObservation, error) {
	if o == nil || o.admin == nil || ctx == nil || ctx.Err() != nil ||
		vm.ScaleSetID != o.scaleSetID || vm.Name == "" ||
		(vm.State != "draining" && vm.State != "stopped") || !vm.CleanupRequested || vm.UnknownOutcome ||
		!store.ValidID(vm.ID) || vm.Name != o.instanceNames[vm.InstanceID] ||
		vm.ExternalRunnerID <= 0 || vm.ExternalRunnerName != o.expectedRunnerName(vm.InstanceID) {
		return RunnerObservation{}, errors.New("invalid durable runner identity for drain")
	}
	if !provesJobCompleted(job) || job.JobID == "" || job.WorkflowRunID <= 0 || job.WorkflowRef == "" ||
		jobFullRepository(job) != vm.Repository ||
		job.RunnerID != int(vm.ExternalRunnerID) || job.RunnerName != vm.ExternalRunnerName || job.Result == "" ||
		job.FinishTime.IsZero() || job.FinishTime.After(time.Now().Add(time.Minute)) {
		return RunnerObservation{}, errors.New("terminal job event does not prove completion for this runner")
	}
	identity, exists, err := o.admin.RunnerByID(ctx, job.RunnerID)
	if err != nil {
		return RunnerObservation{}, fmt.Errorf("verify runner before deregistration: %w", err)
	}
	if exists && (identity.ID != job.RunnerID || identity.Name != vm.ExternalRunnerName) {
		return RunnerObservation{}, errors.New("refusing to deregister a foreign GitHub runner")
	}
	if exists {
		if err := o.admin.RemoveRunner(ctx, job.RunnerID); err != nil {
			return RunnerObservation{}, fmt.Errorf("deregister completed GitHub runner: %w", err)
		}
	}
	_, remains, err := o.admin.RunnerByID(ctx, job.RunnerID)
	if err != nil {
		return RunnerObservation{}, fmt.Errorf("verify runner deregistration: %w", err)
	}
	if remains {
		return RunnerObservation{}, errors.New("GitHub runner remains registered after deregistration")
	}
	evidenceID, err := store.NewID()
	if err != nil {
		return RunnerObservation{}, errors.New("create runner drain evidence ID")
	}
	return RunnerObservation{RunnerID: vm.ExternalRunnerID, RunnerName: vm.ExternalRunnerName,
		EvidenceID: evidenceID, ObservedAt: time.Now().UTC(), Drained: true, NoActiveJob: true,
		RunnerDeregistered: true}, nil
}

// RunnerExists reports whether GitHub still has the given runner ID registered
// in this scale set.
func (o *GitHubRunnerObserver) RunnerExists(ctx context.Context, runnerID int64) (bool, error) {
	if o == nil || o.admin == nil || ctx == nil || ctx.Err() != nil || runnerID <= 0 {
		return false, errors.New("invalid GitHub runner existence lookup")
	}
	_, exists, err := o.admin.RunnerByID(ctx, int(runnerID))
	if err != nil {
		return false, fmt.Errorf("query GitHub runner existence: %w", err)
	}
	return exists, nil
}

var _ RunnerObserver = (*GitHubRunnerObserver)(nil)
var _ RunnerExistenceChecker = (*GitHubRunnerObserver)(nil)
var _ runnerAdmin = (*github.Session)(nil)
