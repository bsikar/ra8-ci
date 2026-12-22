// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func newFakeTofuSession(t *testing.T, script string, timeout time.Duration, diagDir string) *TerraformSession {
	t.Helper()
	if goruntime.GOOS == "windows" {
		t.Skip("shell fixture requires POSIX /bin/sh")
	}
	tmp := t.TempDir()
	envDir := filepath.Join(tmp, "env")
	stateDir := filepath.Join(tmp, "state")
	pluginDir := filepath.Join(tmp, "plugins")
	resID := "0195a3f1-7b4d-7000-8000-000000000010"
	ws := filepath.Join(stateDir, resID)
	tfData := filepath.Join(ws, "tfdata")
	for _, dir := range []string{envDir, stateDir, pluginDir, tfData} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	fakeTofu := filepath.Join(tmp, "tofu")
	if err := os.WriteFile(fakeTofu, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake tofu: %v", err)
	}
	rt := &TerraformRuntime{
		config: TerraformConfig{
			BinaryPath:           fakeTofu,
			Version:              "1.13.0",
			EnvironmentDirectory: envDir,
			StateDirectory:       stateDir,
			PluginCacheDirectory: pluginDir,
			OperationTimeout:     timeout,
			DiagnosticDirectory:  diagDir,
		},
	}
	return &TerraformSession{
		runtime:       rt,
		reservationID: resID,
		workspace:     ws,
		environment: []string{
			"PATH=/usr/bin:/bin",
			"TF_DATA_DIR=" + tfData,
		},
	}
}

func TestTerraformSessionRunClassifiesErrors(t *testing.T) {
	cases := []struct {
		name         string
		script       string
		timeout      time.Duration
		args         []string
		wantKind     TerraformErrorKind
		wantSentinel error
		wantExitCode int
		wantSubstr   string
	}{
		{
			name: "openbao_auth_403_permission_denied",
			script: `#!/bin/sh
echo "Error: Error making API request. Code: 403. Errors: * permission denied" >&2
exit 1
`,
			timeout:      5 * time.Second,
			args:         []string{"apply", "-input=false"},
			wantKind:     TerraformErrorAuth,
			wantSentinel: errTerraformAuth,
			wantExitCode: 1,
			wantSubstr:   "Terraform command failed; reconcile state before retry",
		},
		{
			name: "state_lock_contention",
			script: `#!/bin/sh
echo "Error: Error acquiring the state lock: HTTP status 423 Locked" >&2
exit 1
`,
			timeout:      5 * time.Second,
			args:         []string{"plan", "-input=false"},
			wantKind:     TerraformErrorStateLock,
			wantSentinel: errTerraformStateLock,
			wantExitCode: 1,
			wantSubstr:   "Terraform command failed; reconcile state before retry",
		},
		{
			name: "command_deadline_timeout",
			script: `#!/bin/sh
sleep 5
exit 0
`,
			timeout:      80 * time.Millisecond,
			args:         []string{"apply", "-input=false"},
			wantKind:     TerraformErrorTimeout,
			wantSentinel: errTerraformTimeout,
			wantExitCode: -1,
			wantSubstr:   "Terraform command exceeded its deadline",
		},
		{
			name: "stderr_io_timeout",
			script: `#!/bin/sh
echo "Error: Post https://proxmox.lab.internal:8006/api2/json: dial tcp: i/o timeout" >&2
exit 1
`,
			timeout:      5 * time.Second,
			args:         []string{"apply", "-input=false"},
			wantKind:     TerraformErrorTimeout,
			wantSentinel: errTerraformTimeout,
			wantExitCode: 1,
			wantSubstr:   "Terraform command exceeded its deadline",
		},
		{
			name: "state_drift_stale_plan",
			script: `#!/bin/sh
echo "Error: Saved plan is stale: the given plan file can no longer be applied because the state was changed" >&2
exit 1
`,
			timeout:      5 * time.Second,
			args:         []string{"apply", "-input=false"},
			wantKind:     TerraformErrorStateDrift,
			wantSentinel: errTerraformStateDrift,
			wantExitCode: 1,
			wantSubstr:   "Terraform command failed; reconcile state before retry",
		},
		{
			name: "generic_non_zero_exit",
			script: `#!/bin/sh
echo "Error: unexpected qemu task failure on node pve1" >&2
exit 2
`,
			timeout:      5 * time.Second,
			args:         []string{"apply", "-input=false"},
			wantKind:     TerraformErrorExitCode,
			wantSentinel: errTerraformExitCode,
			wantExitCode: 2,
			wantSubstr:   "Terraform command failed; reconcile state before retry",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session := newFakeTofuSession(t, tc.script, tc.timeout, "")
			err := session.run(context.Background(), nil, tc.args...)
			if err == nil {
				t.Fatal("session.run() = nil, want typed *TerraformError")
			}
			var tfErr *TerraformError
			if !errors.As(err, &tfErr) {
				t.Fatalf("errors.As(err, *TerraformError) = false; err = %v", err)
			}
			if tfErr.Kind != tc.wantKind {
				t.Fatalf("Kind = %q, want %q (err=%v)", tfErr.Kind, tc.wantKind, err)
			}
			if tfErr.Command != tc.args[0] {
				t.Fatalf("Command = %q, want %q", tfErr.Command, tc.args[0])
			}
			if tfErr.ExitCode != tc.wantExitCode {
				t.Fatalf("ExitCode = %d, want %d", tfErr.ExitCode, tc.wantExitCode)
			}
			if !errors.Is(err, errTerraformCommand) {
				t.Fatalf("errors.Is(err, ErrTerraformCommand) = false")
			}
			if !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("errors.Is(err, %v) = false", tc.wantSentinel)
			}
			if !errors.Is(err, &TerraformError{Kind: tc.wantKind}) {
				t.Fatalf("errors.Is(err, &TerraformError{Kind:%q}) = false", tc.wantKind)
			}
			if !IsRecoverableTerraformError(err) {
				t.Fatalf("IsRecoverableTerraformError(err) = false, want true")
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) || !strings.Contains(err.Error(), "reconcile state before retry") {
				t.Fatalf("err.Error() = %q, want %q and reconcile guidance", err.Error(), tc.wantSubstr)
			}
			if tc.wantKind == TerraformErrorTimeout && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("timeout error should satisfy errors.Is(err, context.DeadlineExceeded)")
			}
		})
	}
}

func TestTerraformSessionRunUnknownAndParentCancel(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("shell fixture requires POSIX /bin/sh")
	}
	// Missing binary -> unclassified exec failure (TerraformErrorUnknown).
	session := newFakeTofuSession(t, "#!/bin/sh\nexit 0\n", 5*time.Second, "")
	session.runtime.config.BinaryPath = filepath.Join(t.TempDir(), "does-not-exist-tofu")
	err := session.run(context.Background(), nil, "init")
	var tfErr *TerraformError
	if !errors.As(err, &tfErr) || tfErr.Kind != terraformErrorUnknown || !errors.Is(err, errTerraformUnknown) {
		t.Fatalf("missing binary err = %v, want TerraformErrorUnknown", err)
	}
	if tfErr.ExitCode != -1 {
		t.Fatalf("unknown ExitCode = %d, want -1", tfErr.ExitCode)
	}

	// Parent context cancellation must NOT be treated as a recoverable Terraform failure.
	sleepSession := newFakeTofuSession(t, "#!/bin/sh\nsleep 5\nexit 0\n", 5*time.Second, "")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	cancelErr := sleepSession.run(ctx, nil, "apply")
	if !errors.Is(cancelErr, context.Canceled) {
		t.Fatalf("parent cancel err = %v, want context.Canceled", cancelErr)
	}
	if IsRecoverableTerraformError(cancelErr) {
		t.Fatalf("IsRecoverableTerraformError(parent cancel) = true, want false")
	}
}

func TestTerraformSessionRunRedactsSecretsFromErrors(t *testing.T) {
	secrets := []string{
		"hvs.TOPSECRET_VAULT_TOKEN_987654321",
		"super-secret-approle-secret-id-xyz",
		"Bearer eyJhbGciOi.topsecretpayload.sig",
		"PRIVATE_KEY_MATERIAL_DO_NOT_LEAK",
	}
	script := `#!/bin/sh
cat >&2 <<'ERR'
Error: Vault auth failed (status code: 403, permission denied)
VAULT_TOKEN=hvs.TOPSECRET_VAULT_TOKEN_987654321
secret_id=super-secret-approle-secret-id-xyz
Authorization: Bearer eyJhbGciOi.topsecretpayload.sig
-----BEGIN PRIVATE KEY-----
PRIVATE_KEY_MATERIAL_DO_NOT_LEAK
-----END PRIVATE KEY-----
ERR
exit 1
`
	diagDir := filepath.Join(t.TempDir(), "diag")
	if err := os.MkdirAll(diagDir, 0o700); err != nil {
		t.Fatalf("mkdir diagDir: %v", err)
	}

	for _, dir := range []string{"", diagDir} {
		session := newFakeTofuSession(t, script, 5*time.Second, dir)
		err := session.run(context.Background(), nil, "apply")
		if !errors.Is(err, errTerraformAuth) {
			t.Fatalf("diag=%q err = %v, want ErrTerraformAuth", dir, err)
		}
		rendered := strings.Join([]string{
			err.Error(),
			fmt.Sprintf("%+v", err),
			fmt.Sprintf("%#v", err),
		}, "\n")
		for _, secret := range secrets {
			if strings.Contains(rendered, secret) {
				t.Fatalf("diag=%q error leaked secret %q in %q", dir, secret, rendered)
			}
		}
		if dir != "" && !strings.Contains(err.Error(), "(stderr saved to ") {
			t.Fatalf("expected diagnostic path suffix when DiagnosticDirectory is set, got %q", err.Error())
		}
	}
}

func TestTerraformSessionRunHandlesVerboseStderrOnSuccess(t *testing.T) {
	script := `#!/bin/sh
awk 'BEGIN { for (i = 0; i < 3000; i++) print "warning line " i " padding-padding-padding-padding-padding" }' >&2
exit 0
`
	session := newFakeTofuSession(t, script, 5*time.Second, "")
	if err := session.run(context.Background(), nil, "plan"); err != nil {
		t.Fatalf("verbose stderr on exit 0 failed: %v", err)
	}
}

type lockedStateLedger struct {
	vm store.RunnerVM
	op store.RunnerVMOperation
}

func (l *lockedStateLedger) GetRunnerVM(context.Context, string) (store.RunnerVM, error) {
	return l.vm, nil
}
func (l *lockedStateLedger) ReserveRunnerVM(context.Context, string, store.RunnerVMInput, time.Duration) (store.RunnerVM, bool, error) {
	return store.RunnerVM{}, false, errors.New("unused")
}
func (l *lockedStateLedger) GetRunnerVMOperation(context.Context, string) (store.RunnerVMOperation, error) {
	return l.op, nil
}
func (l *lockedStateLedger) RecordRunnerVMTerraformPlan(context.Context, string, string, int64, string, store.RunnerVMTerraformPlanEvidence) error {
	return errors.New("unused")
}
func (l *lockedStateLedger) BeginRunnerVMTerraformApply(context.Context, string, string, int64, string, string) (bool, error) {
	return false, errors.New("unused")
}
func (l *lockedStateLedger) ReadRunnerVMTerraformState(context.Context, string) ([]byte, bool, error) {
	return nil, false, nil
}
func (l *lockedStateLedger) RunnerVMTerraformStateLocked(context.Context, string) (bool, error) {
	return true, nil
}

func TestReconcileLockedStateAndDriftReturnTypedTerraformErrors(t *testing.T) {
	_, driftErr := terraformLifecycleOutcome("clone", true, true, "")
	if !errors.Is(driftErr, errTerraformStateDrift) || !IsRecoverableTerraformError(driftErr) {
		t.Fatalf("terraformLifecycleOutcome drift err = %v, want recoverable ErrTerraformStateDrift", driftErr)
	}
	if !strings.Contains(driftErr.Error(), "Terraform state and independent provider observation are inconsistent") {
		t.Fatalf("driftErr.Error() = %q, want preserved inconsistency message", driftErr.Error())
	}

	vmID := "0195a3f1-7b4d-7000-8000-000000000020"
	opID := "0195a3f1-7b4d-7000-8000-000000000021"
	startedAt := time.Now().UTC()
	profile := TerraformRunnerProfile{
		InstanceID:   "9030",
		Name:         "ra8ci-pve-9030",
		TemplateID:   "9000",
		TemplateName: "ra8ci-linux-tpl",
		Location:     "pve1",
		Scope:        "ra8ci",
		Storage:      "local-lvm",
	}
	vm := store.RunnerVM{
		ID: vmID,
		RunnerVMInput: store.RunnerVMInput{
			InstanceID:   profile.InstanceID,
			Name:         profile.Name,
			Location:     profile.Location,
			Scope:        profile.Scope,
			Storage:      profile.Storage,
			TemplateID:   profile.TemplateID,
			TemplateName: profile.TemplateName,
		},
		CreationOperationID: opID,
		UnknownOutcome:      true,
		CurrentOperationID:  opID,
	}
	op := store.RunnerVMOperation{
		ID:                      opID,
		RunnerVMID:              vmID,
		Kind:                    "clone",
		Status:                  "unresolved",
		ProviderKind:            store.ProviderKindTerraform,
		PlanSHA256:              strings.Repeat("a", 64),
		StateIdentitySHA256:     terraformRunnerStateIdentity(vmID),
		TerraformApplyStartedAt: &startedAt,
	}
	p := &TerraformRunnerProvisioner{
		ledger: &lockedStateLedger{vm: vm, op: op},
		config: TerraformRunnerConfig{
			Profiles:        map[string]TerraformRunnerProfile{"9030": profile},
			InstanceAllowed: func(id string) bool { return id == "9030" },
		},
	}
	identity := scaleset.Identity{
		InstanceID:          profile.InstanceID,
		Name:                profile.Name,
		Location:            profile.Location,
		Scope:               profile.Scope,
		Storage:             profile.Storage,
		ReservationID:       vmID,
		CreationOperationID: opID,
		RunID:               store.ReservationRunID(vmID),
	}
	_, err := p.Reconcile(context.Background(), opID, identity, "clone", "")
	if !errors.Is(err, errTerraformStateLock) || !IsRecoverableTerraformError(err) {
		t.Fatalf("locked Reconcile err = %v, want recoverable ErrTerraformStateLock", err)
	}
	if !strings.Contains(err.Error(), "Terraform state lock is still held; outcome remains unknown") {
		t.Fatalf("locked Reconcile err = %q, want preserved state lock message", err.Error())
	}
}
