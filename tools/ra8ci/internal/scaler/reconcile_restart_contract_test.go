// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"testing"

	"github.com/bsikar/ra8ci/internal/github"
	"github.com/bsikar/ra8ci/internal/proxmox"
)

func TestRunnerVMRestartContractReconcilesUnresolvedCloneWithoutSecondMutation(t *testing.T) {
	firstHandler, ledger, fake, _, job := testHarness(t)
	fake.taskRunning = true

	ctx := context.Background()
	assigned := github.Message{ScaleSetID: 42, Assigned: []github.Job{assignedJob(job)}}
	if err := firstHandler.Process(ctx, assigned); !errors.Is(err, proxmox.ErrUnknownOutcome) {
		t.Fatalf("Process before clone acknowledgement = %v, want ErrUnknownOutcome", err)
	}
	vmBefore, err := ledger.GetRunnerVMByJob(ctx, 42, job.JobID)
	if err != nil || !vmBefore.UnknownOutcome || vmBefore.State != "cloning" {
		t.Fatalf("vm before restart = %+v, err = %v", vmBefore, err)
	}

	fake.mu.Lock()
	fake.taskRunning = false
	fake.mu.Unlock()

	restarted, err := NewHandler(
		firstHandler.config, ledger, firstHandler.vms, firstHandler.metadata,
		firstHandler.bootstrap, firstHandler.runners, firstHandler.backup, firstHandler.admission,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Reconcile(ctx, github.Statistics{}); err != nil {
		t.Fatalf("startup Reconcile after restart = %v", err)
	}

	vmAfter, err := ledger.GetRunnerVMByJob(ctx, 42, job.JobID)
	if err != nil {
		t.Fatal(err)
	}
	if vmAfter.UnknownOutcome || vmAfter.State != "stopped" || vmAfter.CurrentOperationID != "" {
		t.Fatalf("vm after startup Reconcile = %+v, want resolved stopped VM", vmAfter)
	}
	opAfter, err := ledger.GetRunnerVMOperation(ctx, vmBefore.CurrentOperationID)
	if err != nil || opAfter.Status != "succeeded" {
		t.Fatalf("operation after startup Reconcile = %+v, err = %v", opAfter, err)
	}
	fake.mu.Lock()
	cloneCalls := fake.cloneCalls
	startCalls := fake.startCalls
	fake.mu.Unlock()
	if cloneCalls != 1 || startCalls != 0 {
		t.Fatalf("cloneCalls=%d startCalls=%d, want 1 clone and 0 starts during startup Reconcile", cloneCalls, startCalls)
	}
}
