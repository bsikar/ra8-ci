// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const (
	// TargetModelParityWorkflow is the bsikar/ra8-firmware workflow that runs
	// tests/zig_build_graph/target_model_parity_test.zig against a candidate
	// ra8-target-model commit via Zig 0.17.0 --fork.
	TargetModelParityWorkflow = "target-model-parity.yml"
)

// SiliconParityRequest configures cross-repo dispatch of ra8-target-model PR
// parity validation against ra8-firmware's target_model_parity_test.zig.
type SiliconParityRequest struct {
	TargetModelSHA     string
	TargetModelZigHash string
	PRNumber           int
	FirmwareRef        string
	WorkflowFile       string
	DryRun             bool
	GitHub             GitHubAPI
}

// SiliconParityResult captures the validated dispatch payload and execution status.
type SiliconParityResult struct {
	TargetRepo   string            `json:"target_repo"`
	WorkflowFile string            `json:"workflow_file"`
	FirmwareRef  string            `json:"firmware_ref"`
	TarballURL   string            `json:"tarball_url"`
	Inputs       map[string]string `json:"inputs"`
	DryRun       bool              `json:"dry_run"`
	Dispatched   bool              `json:"dispatched"`
}

// DispatchSiliconParity validates candidate commit SHA + Zig content hash and
// dispatches ra8-firmware's silicon parity workflow (or returns the validated
// dispatch plan in DryRun mode).
func DispatchSiliconParity(ctx context.Context, req SiliconParityRequest) (SiliconParityResult, error) {
	if err := ValidateCommitSHA(req.TargetModelSHA); err != nil {
		return SiliconParityResult{}, err
	}
	if err := ValidateZigHash(req.TargetModelZigHash); err != nil {
		return SiliconParityResult{}, err
	}
	if !strings.HasPrefix(req.TargetModelZigHash, TargetModelDepName+"-") {
		return SiliconParityResult{}, fmt.Errorf("target_model_zig_hash %q must begin with %q", req.TargetModelZigHash, TargetModelDepName+"-")
	}
	if req.PRNumber < 0 {
		return SiliconParityResult{}, errors.New("pr number must be non-negative")
	}
	leaf, ok := LookupLeafByDep(TargetModelDepName)
	if !ok {
		return SiliconParityResult{}, errors.New("canonical ra8_target_model leaf not registered")
	}
	tarballURL, err := ArchiveCommitURL(leaf.Repo, req.TargetModelSHA)
	if err != nil {
		return SiliconParityResult{}, err
	}
	fwRef := strings.TrimSpace(req.FirmwareRef)
	if fwRef == "" {
		fwRef = DefaultTargetBranch
	}
	workflowFile := strings.TrimSpace(req.WorkflowFile)
	if workflowFile == "" {
		workflowFile = TargetModelParityWorkflow
	}
	inputs := map[string]string{
		"source_repo":           leaf.Repo,
		"target_model_commit":   req.TargetModelSHA,
		"target_model_zig_hash": req.TargetModelZigHash,
	}
	if req.PRNumber > 0 {
		inputs["pr_number"] = fmt.Sprint(req.PRNumber)
	}
	res := SiliconParityResult{
		TargetRepo:   FirmwareRepo,
		WorkflowFile: workflowFile,
		FirmwareRef:  fwRef,
		TarballURL:   tarballURL,
		Inputs:       inputs,
		DryRun:       req.DryRun,
	}
	if req.DryRun {
		return res, nil
	}
	if req.GitHub == nil {
		return SiliconParityResult{}, errors.New("GitHub client is required for live silicon parity dispatch")
	}
	if err := req.GitHub.DispatchWorkflow(ctx, FirmwareRepo, workflowFile, fwRef, inputs); err != nil {
		return SiliconParityResult{}, err
	}
	res.Dispatched = true
	return res, nil
}
