// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/bsikar/ra8-ci/engine/internal/provision"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// quarantinedTerraformError carries the durable reservation context for a
// recoverable Terraform failure whose runner_vms row is already quarantined
// with unknown_outcome=true in the ledger.
type quarantinedTerraformError struct {
	reservationID string
	instanceID    string
	operationID   string
	operationKind string
	cause         error
}

func (e *quarantinedTerraformError) Error() string {
	if e == nil || e.cause == nil {
		return ""
	}
	return e.cause.Error()
}

func (e *quarantinedTerraformError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

func wrapQuarantinedTerraformError(vm store.RunnerVM, opID, opKind string, err error) error {
	if err == nil || !provision.IsRecoverableTerraformError(err) {
		return err
	}
	var existing *quarantinedTerraformError
	if errors.As(err, &existing) {
		return err
	}
	return &quarantinedTerraformError{
		reservationID: vm.ID,
		instanceID:    vm.InstanceID,
		operationID:   opID,
		operationKind: opKind,
		cause:         err,
	}
}

// quarantineTerraformFailure checks whether err is a recoverable Terraform
// failure on an already-quarantined reservation (unknown_outcome=true). When
// true, it emits a structured alertable event and returns true so the caller
// isolates the failing row instead of terminating the controller process.
func (h *Handler) quarantineTerraformFailure(ctx context.Context, phase, jobID string, fallbackVM *store.RunnerVM, err error) bool {
	if h == nil || err == nil {
		return false
	}
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	if errors.Is(err, store.ErrUnavailable) {
		return false
	}
	var tfErr *provision.TerraformError
	if !errors.As(err, &tfErr) || !tfErr.Recoverable() {
		return false
	}
	var quarantined *quarantinedTerraformError
	hasQuarantined := errors.As(err, &quarantined)
	if !hasQuarantined && (fallbackVM == nil || !fallbackVM.UnknownOutcome) {
		return false
	}

	payload := map[string]any{
		"event":                "terraform_reservation_quarantined",
		"phase":                phase,
		"provider":             h.config.Provider,
		"scale_set_id":         h.config.ScaleSetID,
		"unknown_outcome":      true,
		"terraform_error_kind": string(tfErr.Kind),
		"terraform_command":    tfErr.Command,
		"error":                err.Error(),
	}
	if tfErr.ExitCode > 0 {
		payload["exit_code"] = tfErr.ExitCode
	}
	if h.config.Repository != "" {
		payload["repository"] = h.config.Repository
	}
	if jobID != "" {
		payload["job_id"] = jobID
	}
	if hasQuarantined {
		if quarantined.reservationID != "" {
			payload["reservation_id"] = quarantined.reservationID
		}
		if quarantined.instanceID != "" {
			payload["instance_id"] = quarantined.instanceID
		}
		if quarantined.operationID != "" {
			payload["operation_id"] = quarantined.operationID
		}
		if quarantined.operationKind != "" {
			payload["operation_kind"] = quarantined.operationKind
		}
	} else if fallbackVM != nil {
		if fallbackVM.ID != "" {
			payload["reservation_id"] = fallbackVM.ID
		}
		if fallbackVM.InstanceID != "" {
			payload["instance_id"] = fallbackVM.InstanceID
		}
		if fallbackVM.CurrentOperationID != "" {
			payload["operation_id"] = fallbackVM.CurrentOperationID
		}
		if jobID == "" && fallbackVM.JobID != "" {
			payload["job_id"] = fallbackVM.JobID
		}
	}

	if h.config.OnTerraformQuarantined != nil {
		h.config.OnTerraformQuarantined(payload)
		return true
	}
	if line, mErr := json.Marshal(payload); mErr == nil {
		_, _ = os.Stderr.Write(append(line, '\n'))
	}
	return true
}
