// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
)

// TerraformErrorKind classifies failures reported by TerraformSession.run() and
// Terraform lifecycle reconciliation without exposing raw child stderr.
type TerraformErrorKind string

const (
	TerraformErrorAuth       TerraformErrorKind = "auth"
	TerraformErrorStateLock  TerraformErrorKind = "state_lock"
	TerraformErrorTimeout    TerraformErrorKind = "timeout"
	TerraformErrorStateDrift TerraformErrorKind = "state_drift"
	TerraformErrorExitCode   TerraformErrorKind = "exit_code"
	terraformErrorUnknown    TerraformErrorKind = "unknown"
)

// Sentinel errors matched via errors.Is against *TerraformError values.
var (
	errTerraformCommand    = errors.New("Terraform command failed; reconcile state before retry")
	errTerraformAuth       = errors.New("Terraform authentication or authorization failed")
	errTerraformStateLock  = errors.New("Terraform state lock contention")
	errTerraformTimeout    = errors.New("Terraform command exceeded its deadline")
	errTerraformStateDrift = errors.New("Terraform state drift or refresh mismatch")
	errTerraformExitCode   = errors.New("Terraform command exited with non-zero status")
	errTerraformUnknown    = errors.New("Terraform command failed with unclassified error")
)

// TerraformError is the structured, redacted error returned when an OpenTofu /
// Terraform command or reconciliation check fails. It never stores raw stderr
// or stdout so secrets emitted by providers or backends cannot leak into logs.
type TerraformError struct {
	Kind      TerraformErrorKind
	Command   string
	ExitCode  int
	SavedPath string
	Detail    string
	Err       error
}

// Error preserves the existing reconcile guidance and safe diagnostic suffix
// while adding fixed-vocabulary classification metadata.
func (e *TerraformError) Error() string {
	if e == nil {
		return errTerraformCommand.Error()
	}
	kind := e.Kind
	if kind == "" {
		kind = terraformErrorUnknown
	}
	cmd := e.Command
	if cmd == "" {
		cmd = "unknown"
	}
	prefix := "Terraform command failed; reconcile state before retry"
	if kind == TerraformErrorTimeout {
		prefix = "Terraform command exceeded its deadline; reconcile state before retry"
	}
	var meta string
	if e.ExitCode > 0 {
		meta = fmt.Sprintf(" (kind=%s, command=%s, exit_code=%d)", kind, cmd, e.ExitCode)
	} else {
		meta = fmt.Sprintf(" (kind=%s, command=%s)", kind, cmd)
	}
	if e.Detail != "" {
		return prefix + meta + ": " + e.Detail + e.SavedPath
	}
	return prefix + meta + e.SavedPath
}

// Unwrap exposes ErrTerraformCommand, the kind-specific sentinel, and any safe
// underlying sentinel (such as context.DeadlineExceeded) for errors.Is/As.
func (e *TerraformError) Unwrap() []error {
	if e == nil {
		return nil
	}
	out := make([]error, 0, 3)
	out = append(out, errTerraformCommand)
	if sentinel := terraformErrorKindSentinel(e.Kind); sentinel != nil {
		out = append(out, sentinel)
	}
	if e.Err != nil {
		out = append(out, e.Err)
	}
	return out
}

// Is supports matching against *TerraformError targets by Kind (and optional Command).
func (e *TerraformError) Is(target error) bool {
	if e == nil {
		return false
	}
	other, ok := target.(*TerraformError)
	if !ok || other == nil {
		return false
	}
	if other.Kind != "" && e.Kind != other.Kind {
		return false
	}
	if other.Command != "" && e.Command != other.Command {
		return false
	}
	return true
}

// Recoverable reports whether this Terraform failure should quarantine only the
// affected reservation (unknown_outcome=true) rather than terminating the
// controller process.
func (e *TerraformError) Recoverable() bool {
	if e == nil || errors.Is(e.Err, context.Canceled) {
		return false
	}
	switch e.Kind {
	case TerraformErrorAuth,
		TerraformErrorStateLock,
		TerraformErrorTimeout,
		TerraformErrorStateDrift,
		TerraformErrorExitCode,
		terraformErrorUnknown:
		return true
	default:
		return false
	}
}

// IsRecoverableTerraformError reports whether err wraps a recoverable
// *TerraformError and is not a caller context cancellation.
func IsRecoverableTerraformError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var tfErr *TerraformError
	return errors.As(err, &tfErr) && tfErr.Recoverable()
}

func terraformErrorKindSentinel(kind TerraformErrorKind) error {
	switch kind {
	case TerraformErrorAuth:
		return errTerraformAuth
	case TerraformErrorStateLock:
		return errTerraformStateLock
	case TerraformErrorTimeout:
		return errTerraformTimeout
	case TerraformErrorStateDrift:
		return errTerraformStateDrift
	case TerraformErrorExitCode:
		return errTerraformExitCode
	default:
		return errTerraformUnknown
	}
}

// classifyTerraformError inspects bounded child stderr in memory (zeroizing
// its scratch buffer before returning) and returns a safe typed TerraformError.
func classifyTerraformError(command string, runErr, cmdCtxErr error, stderr []byte, savedPath string) *TerraformError {
	exitCode := -1
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		exitCode = exitErr.ExitCode()
	}

	if errors.Is(cmdCtxErr, context.DeadlineExceeded) || errors.Is(runErr, context.DeadlineExceeded) {
		return &TerraformError{
			Kind:      TerraformErrorTimeout,
			Command:   command,
			ExitCode:  exitCode,
			SavedPath: savedPath,
			Err:       context.DeadlineExceeded,
		}
	}

	kind := classifyTerraformStderr(stderr, exitCode)
	var cause error
	if kind == TerraformErrorTimeout {
		cause = context.DeadlineExceeded
	}
	return &TerraformError{
		Kind:      kind,
		Command:   command,
		ExitCode:  exitCode,
		SavedPath: savedPath,
		Err:       cause,
	}
}

func classifyTerraformStderr(stderr []byte, exitCode int) TerraformErrorKind {
	if len(stderr) > 0 {
		lower := bytes.ToLower(stderr)
		defer clear(lower)

		if matchesAnyBytes(lower, terraformStateLockPatterns) ||
			(bytes.Contains(lower, []byte("state lock")) &&
				matchesAnyBytes(lower, terraformStateLockContextPatterns)) {
			return TerraformErrorStateLock
		}
		if matchesAnyBytes(lower, terraformAuthPatterns) {
			return TerraformErrorAuth
		}
		if matchesAnyBytes(lower, terraformStateDriftPatterns) ||
			(bytes.Contains(lower, []byte("checksum")) && bytes.Contains(lower, []byte("mismatch"))) ||
			((bytes.Contains(lower, []byte("state")) || bytes.Contains(lower, []byte("refresh"))) &&
				matchesAnyBytes(lower, terraformStateDriftMissingPatterns)) {
			return TerraformErrorStateDrift
		}
		if matchesAnyBytes(lower, terraformTimeoutPatterns) {
			return TerraformErrorTimeout
		}
	}
	if exitCode > 0 {
		return TerraformErrorExitCode
	}
	return terraformErrorUnknown
}

func matchesAnyBytes(haystack []byte, needles [][]byte) bool {
	for _, needle := range needles {
		if bytes.Contains(haystack, needle) {
			return true
		}
	}
	return false
}

var (
	terraformStateLockPatterns = [][]byte{
		[]byte("error acquiring the state lock"),
		[]byte("error locking state"),
		[]byte("423 locked"),
		[]byte("http status 423"),
		[]byte("status code: 423"),
		[]byte("status code 423"),
		[]byte("response code 423"),
		[]byte("lock timeout"),
		[]byte("timed out waiting for lock"),
	}
	terraformStateLockContextPatterns = [][]byte{
		[]byte("locked"),
		[]byte("423"),
		[]byte("lock info"),
		[]byte("already locked"),
	}
	terraformAuthPatterns = [][]byte{
		[]byte("permission denied"),
		[]byte("code: 403"),
		[]byte("status code: 403"),
		[]byte("status code 403"),
		[]byte("status 403"),
		[]byte("http 403"),
		[]byte("403 forbidden"),
		[]byte("code: 401"),
		[]byte("status code: 401"),
		[]byte("status code 401"),
		[]byte("status 401"),
		[]byte("http 401"),
		[]byte("401 unauthorized"),
		[]byte("invalid token"),
		[]byte("bad token"),
		[]byte("token expired"),
		[]byte("missing client token"),
		[]byte("invalid role id"),
		[]byte("invalid secret id"),
		[]byte("authentication failed"),
		[]byte("unauthorized"),
		[]byte("access denied"),
		[]byte("certificate signed by unknown authority"),
		[]byte("bad certificate"),
		[]byte("certificate has expired"),
	}
	terraformStateDriftPatterns = [][]byte{
		[]byte("state drift"),
		[]byte("drifted"),
		[]byte("saved plan is stale"),
		[]byte("plan is stale"),
		[]byte("state snapshot was created by"),
		[]byte("state serial"),
		[]byte("failed to refresh"),
		[]byte("error refreshing state"),
		[]byte("resource already exists"),
		[]byte("already exists"),
		[]byte("state is out of sync"),
		[]byte("objects have changed outside of"),
		[]byte("inconsistent dependency lock file"),
	}
	terraformStateDriftMissingPatterns = [][]byte{
		[]byte("does not exist"),
		[]byte("not found"),
		[]byte("lineage"),
	}
	terraformTimeoutPatterns = [][]byte{
		[]byte("context deadline exceeded"),
		[]byte("client.timeout exceeded"),
		[]byte("i/o timeout"),
		[]byte("timed out waiting"),
		[]byte("operation timed out"),
		[]byte("request timeout"),
		[]byte("504 gateway timeout"),
	}
)

// boundedStderrBuffer captures up to limit bytes of child stderr for in-memory
// error classification and optional diagnostic saving, discarding excess bytes
// without failing writes so verbose warnings never break a succeeding command.
type boundedStderrBuffer struct {
	data  []byte
	limit int
}

func (b *boundedStderrBuffer) Write(p []byte) (int, error) {
	if b != nil && b.limit > len(b.data) {
		remaining := b.limit - len(b.data)
		if len(p) <= remaining {
			b.data = append(b.data, p...)
		} else {
			b.data = append(b.data, p[:remaining]...)
		}
	}
	return len(p), nil
}

func (b *boundedStderrBuffer) Bytes() []byte {
	if b == nil {
		return nil
	}
	return b.data
}

func (b *boundedStderrBuffer) Clear() {
	if b != nil {
		clear(b.data)
		b.data = nil
	}
}
