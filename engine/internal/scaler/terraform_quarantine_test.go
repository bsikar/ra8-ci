// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	actionsscaleset "github.com/actions/scaleset"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/provision"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
	"github.com/google/uuid"
)

type quarantineTestLedger struct {
	*recordingCloneNotFoundLedger
}

func newQuarantineTestLedger() *quarantineTestLedger {
	return &quarantineTestLedger{
		recordingCloneNotFoundLedger: &recordingCloneNotFoundLedger{
			multiVMDirectLedger: newMultiVMDirectLedger(),
		},
	}
}

func (l *quarantineTestLedger) ListUnresolvedRunnerVMs(_ context.Context, scaleSetID int64, _ int) ([]store.RunnerVM, error) {
	var out []store.RunnerVM
	for _, vm := range l.vms {
		if vm.ScaleSetID == scaleSetID && vm.UnknownOutcome {
			out = append(out, *vm)
		}
	}
	return out, nil
}

func (l *quarantineTestLedger) BeginRunnerVMOperation(_ context.Context, _ string, reservationID string, generation int64, kind string, _ store.RunnerVMSafetyEvidence) (store.RunnerVMOperation, error) {
	for _, vm := range l.vms {
		if vm.ID != reservationID || vm.Generation != generation {
			continue
		}
		opID := vm.CreationOperationID
		if kind != "clone" || opID == "" {
			opID, _ = store.NewID()
		}
		pending := map[string]string{
			"clone":   "cloning",
			"start":   "starting",
			"stop":    "stopping",
			"destroy": "deleting",
		}[kind]
		from := vm.State
		vm.Generation++
		vm.State = pending
		vm.UnknownOutcome = true
		vm.CurrentOperationID = opID
		op := store.RunnerVMOperation{
			ID:           opID,
			RunnerVMID:   vm.ID,
			Kind:         kind,
			FromState:    from,
			PendingState: pending,
			Generation:   vm.Generation,
			Status:       "unresolved",
			ProviderKind: store.ProviderKindDirect,
		}
		l.ops[opID] = op
		return op, nil
	}
	return store.RunnerVMOperation{}, store.ErrConflict
}

type tfQuarantineVMs struct {
	mu           sync.Mutex
	cloneErrByID map[string]error
	stopErrByID  map[string]error
	recErrByOp   map[string]error
	statusByID   map[string]string
	reconciled   []string
	cloned       []string
}

func (f *tfQuarantineVMs) Get(_ context.Context, id scaleset.Identity) (scaleset.VM, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	status := "running"
	if s, ok := f.statusByID[id.InstanceID]; ok {
		status = s
	}
	return scaleset.VM{
		Identity:     id,
		Status:       status,
		ConfigDigest: strings.Repeat("b", 40),
	}, nil
}

func (f *tfQuarantineVMs) Clone(_ context.Context, action scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.cloneErrByID[spec.Target.InstanceID]; err != nil {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{OperationID: action.ID, Cause: err}
	}
	if f.statusByID == nil {
		f.statusByID = make(map[string]string)
	}
	f.statusByID[spec.Target.InstanceID] = "stopped"
	f.cloned = append(f.cloned, spec.Target.InstanceID)
	return scaleset.Result{ProviderTaskID: "task-clone-" + spec.Target.InstanceID}, nil
}

func (f *tfQuarantineVMs) Start(_ context.Context, _ scaleset.Action, id scaleset.Identity) (scaleset.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusByID == nil {
		f.statusByID = make(map[string]string)
	}
	f.statusByID[id.InstanceID] = "running"
	return scaleset.Result{ProviderTaskID: "task-start-" + id.InstanceID}, nil
}

func (f *tfQuarantineVMs) Stop(_ context.Context, action scaleset.Action, id scaleset.Identity, _ scaleset.IdleProof) (scaleset.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.stopErrByID[id.InstanceID]; err != nil {
		return scaleset.Result{}, &scaleset.UnknownOutcomeError{OperationID: action.ID, Cause: err}
	}
	return scaleset.Result{ProviderTaskID: "task-stop-" + id.InstanceID}, nil
}

func (f *tfQuarantineVMs) Destroy(_ context.Context, _ scaleset.Action, id scaleset.Identity, _ scaleset.DestroyProof) (scaleset.Result, error) {
	return scaleset.Result{ProviderTaskID: "task-destroy-" + id.InstanceID}, nil
}

func (f *tfQuarantineVMs) Reconcile(_ context.Context, operationID string, _ scaleset.Identity, _, _ string) (scaleset.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.recErrByOp[operationID]; err != nil {
		return scaleset.Result{}, err
	}
	f.reconciled = append(f.reconciled, operationID)
	return scaleset.Result{ProviderTaskID: "task-reconciled-" + operationID}, nil
}

func TestReconcileQuarantinesRecoverableTerraformErrorAndContinues(t *testing.T) {
	kinds := []provision.TerraformErrorKind{
		provision.TerraformErrorAuth,
		provision.TerraformErrorStateLock,
		provision.TerraformErrorTimeout,
		provision.TerraformErrorStateDrift,
		provision.TerraformErrorExitCode,
	}
	for _, kind := range kinds {
		t.Run(string(kind), func(t *testing.T) {
			ledger := newQuarantineTestLedger()
			vm1ID, _ := store.NewID()
			op1ID, _ := store.NewID()
			vm2ID, _ := store.NewID()
			op2ID, _ := store.NewID()
			tplDigest := strings.Repeat("a", 40)

			vm1 := &store.RunnerVM{
				ID:                  vm1ID,
				RunnerVMInput:       store.RunnerVMInput{ScaleSetID: 5, JobID: "job-bad", Provider: "proxmox", Location: "pve1", Scope: "ra8ci", Storage: "local-lvm", InstanceID: "9030", Name: "ra8-pve-9030", TemplateID: "9000", TemplateName: "tpl", TemplateDigest: tplDigest},
				CreationOperationID: op1ID,
				State:               "cloning",
				Generation:          2,
				UnknownOutcome:      true,
				CurrentOperationID:  op1ID,
			}
			vm2 := &store.RunnerVM{
				ID:                  vm2ID,
				RunnerVMInput:       store.RunnerVMInput{ScaleSetID: 5, JobID: "job-good", Provider: "proxmox", Location: "pve1", Scope: "ra8ci", Storage: "local-lvm", InstanceID: "9031", Name: "ra8-pve-9031", TemplateID: "9000", TemplateName: "tpl", TemplateDigest: tplDigest},
				CreationOperationID: op2ID,
				State:               "cloning",
				Generation:          2,
				UnknownOutcome:      true,
				CurrentOperationID:  op2ID,
			}
			ledger.vms = append(ledger.vms, vm1, vm2)
			ledger.ops[op1ID] = store.RunnerVMOperation{
				ID: op1ID, RunnerVMID: vm1ID, Kind: "clone", FromState: "reserved", PendingState: "cloning", Generation: 2, Status: "unresolved", ProviderKind: store.ProviderKindTerraform,
			}
			ledger.ops[op2ID] = store.RunnerVMOperation{
				ID: op2ID, RunnerVMID: vm2ID, Kind: "clone", FromState: "reserved", PendingState: "cloning", Generation: 2, Status: "unresolved", ProviderKind: store.ProviderKindDirect,
			}

			var events []map[string]any
			vms := &tfQuarantineVMs{
				recErrByOp: map[string]error{
					op1ID: &provision.TerraformError{Kind: kind, Command: "state", ExitCode: 1},
				},
			}
			h := &Handler{
				ledger: ledger,
				vms:    vms,
				config: Options{
					Actor:                  "ra8-ci-controller",
					ScaleSetID:             5,
					Provider:               "proxmox",
					Location:               "pve1",
					Scope:                  "ra8ci",
					Storage:                "local-lvm",
					TemplateID:             "9000",
					TemplateName:           "tpl",
					TemplateDigest:         tplDigest,
					InstanceIDs:            []string{"9030", "9031"},
					InstanceNames:          map[string]string{"9030": "ra8-pve-9030", "9031": "ra8-pve-9031"},
					OnTerraformQuarantined: func(ev map[string]any) { events = append(events, ev) },
				},
			}

			if err := h.Reconcile(context.Background(), github.Statistics{}); err != nil {
				t.Fatalf("Reconcile() error = %v, want nil (quarantine failing row only)", err)
			}
			if !vm1.UnknownOutcome {
				t.Fatalf("vm1.UnknownOutcome = false, want true (must remain quarantined)")
			}
			if vm2.UnknownOutcome {
				t.Fatalf("vm2.UnknownOutcome = true, want false (healthy row must reconcile)")
			}
			if len(events) != 1 {
				t.Fatalf("quarantine events = %d, want 1", len(events))
			}
			if events[0]["event"] != "terraform_reservation_quarantined" ||
				events[0]["phase"] != "reconcile" ||
				events[0]["terraform_error_kind"] != string(kind) ||
				events[0]["reservation_id"] != vm1ID ||
				events[0]["unknown_outcome"] != true {
				t.Fatalf("unexpected quarantine payload: %+v", events[0])
			}
		})
	}
}

func TestNonRecoverableErrorsStillPropagateFromReconcile(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "store_unavailable", err: store.ErrUnavailable},
		{name: "context_canceled", err: context.Canceled},
		{name: "plain_non_terraform_error", err: errors.New("unexpected provider invariant failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ledger := newQuarantineTestLedger()
			vmID, _ := store.NewID()
			opID, _ := store.NewID()
			tplDigest := strings.Repeat("a", 40)
			vm := &store.RunnerVM{
				ID:                  vmID,
				RunnerVMInput:       store.RunnerVMInput{ScaleSetID: 5, JobID: "job-fatal", Provider: "proxmox", Location: "pve1", Scope: "ra8ci", Storage: "local-lvm", InstanceID: "9030", Name: "ra8-pve-9030", TemplateID: "9000", TemplateName: "tpl", TemplateDigest: tplDigest},
				CreationOperationID: opID,
				State:               "cloning",
				Generation:          2,
				UnknownOutcome:      true,
				CurrentOperationID:  opID,
			}
			ledger.vms = append(ledger.vms, vm)
			ledger.ops[opID] = store.RunnerVMOperation{
				ID: opID, RunnerVMID: vmID, Kind: "clone", FromState: "reserved", PendingState: "cloning", Generation: 2, Status: "unresolved", ProviderKind: store.ProviderKindTerraform,
			}
			h := &Handler{
				ledger: ledger,
				vms:    &tfQuarantineVMs{recErrByOp: map[string]error{opID: tc.err}},
				config: Options{
					Actor:          "ra8-ci-controller",
					ScaleSetID:     5,
					Provider:       "proxmox",
					Location:       "pve1",
					Scope:          "ra8ci",
					Storage:        "local-lvm",
					TemplateID:     "9000",
					TemplateName:   "tpl",
					TemplateDigest: tplDigest,
					InstanceIDs:    []string{"9030"},
					InstanceNames:  map[string]string{"9030": "ra8-pve-9030"},
				},
			}
			err := h.Reconcile(context.Background(), github.Statistics{})
			if !errors.Is(err, tc.err) {
				t.Fatalf("Reconcile() error = %v, want %v", err, tc.err)
			}
		})
	}
}

type quarantineTestMetadata struct {
	commit string
}

func (m quarantineTestMetadata) Resolve(_ context.Context, job github.Job) (Metadata, error) {
	return Metadata{
		JobID:           job.JobID,
		WorkflowRunID:   job.WorkflowRunID,
		WorkflowAttempt: 1,
		Repository:      job.Owner + "/" + job.Repository,
		CommitSHA:       m.commit,
	}, nil
}

type quarantineTestAdmission struct{}

func (quarantineTestAdmission) Allow(context.Context, github.Job) error { return nil }

type quarantineTestBootstrap struct{}

func (quarantineTestBootstrap) Prepare(_ context.Context, vm store.RunnerVM) (BootstrapReceipt, error) {
	evidenceID, _ := store.NewID()
	now := time.Now()
	sha := strings.Repeat("c", 64)
	return BootstrapReceipt{
		ReservationID:      vm.ID,
		InstanceID:         vm.InstanceID,
		CommitSHA:          vm.CommitSHA,
		GuestOS:            "linux",
		GuestArchitecture:  "amd64",
		ServiceAccount:     "runner",
		RunnerBinarySHA256: sha,
		AgentBinarySHA256:  sha,
		ReadinessSHA256:    sha,
		JITConfigSHA256:    sha,
		JITConfigExpiresAt: now.Add(5 * time.Minute),
		EvidenceID:         evidenceID,
		PreparedAt:         now,
	}, nil
}

type quarantineTestRunners struct{}

func (quarantineTestRunners) Registered(_ context.Context, vm store.RunnerVM, job github.Job) (RunnerObservation, error) {
	evID, _ := store.NewID()
	return RunnerObservation{
		RunnerID:   int64(job.RunnerID),
		RunnerName: job.RunnerName,
		EvidenceID: evID,
		ObservedAt: time.Now(),
	}, nil
}

func (quarantineTestRunners) DrainAndDeregister(_ context.Context, vm store.RunnerVM, _ github.Job) (RunnerObservation, error) {
	evID, _ := store.NewID()
	return RunnerObservation{
		RunnerID:           vm.ExternalRunnerID,
		RunnerName:         vm.ExternalRunnerName,
		EvidenceID:         evID,
		ObservedAt:         time.Now(),
		Drained:            true,
		NoActiveJob:        true,
		RunnerDeregistered: true,
	}, nil
}

type quarantineTestInbox struct {
	mu     sync.Mutex
	marked []int
}

func (i *quarantineTestInbox) Save(context.Context, github.Message) error { return nil }
func (i *quarantineTestInbox) Pending(context.Context, int) ([]github.Message, error) {
	return nil, nil
}
func (i *quarantineTestInbox) MarkProcessed(_ context.Context, m github.Message) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.marked = append(i.marked, m.MessageID)
	return nil
}

type quarantineTestListenerClient struct {
	session    actionsscaleset.RunnerScaleSetSession
	getMessage func(context.Context, int, int) (*actionsscaleset.RunnerScaleSetMessage, error)
}

func (c *quarantineTestListenerClient) Session() actionsscaleset.RunnerScaleSetSession {
	return c.session
}
func (c *quarantineTestListenerClient) GetMessage(ctx context.Context, lastID, maxCap int) (*actionsscaleset.RunnerScaleSetMessage, error) {
	return c.getMessage(ctx, lastID, maxCap)
}
func (c *quarantineTestListenerClient) DeleteMessage(context.Context, int) error { return nil }
func (c *quarantineTestListenerClient) AcquireJobs(_ context.Context, ids []int64) ([]int64, error) {
	return ids, nil
}

func TestControllerSurvivesRecoverableTerraformFailureAcrossReconcileAndProcess(t *testing.T) {
	ledger := newQuarantineTestLedger()
	tplDigest := strings.Repeat("a", 40)
	commitSHA := strings.Repeat("d", 40)
	approvalID, _ := store.NewID()

	// Pre-seed 1 unresolved reservation that fails Reconcile with OpenBao auth error,
	// plus 1 running registered reservation whose Completed -> Stop fails with Terraform timeout.
	badRecVMID, _ := store.NewID()
	badRecOpID, _ := store.NewID()
	badRecVM := &store.RunnerVM{
		ID:                  badRecVMID,
		RunnerVMInput:       store.RunnerVMInput{ScaleSetID: 7, JobID: "job-stuck-reconcile", WorkflowRunID: 1, WorkflowAttempt: 1, Repository: "bsikar/ra8-firmware", WorkflowRef: "refs/heads/main", CommitSHA: commitSHA, Provider: "proxmox", Location: "pve1", Scope: "ra8ci", Storage: "local-lvm", InstanceID: "9030", Name: "ra8-pve-9030", TemplateID: "9000", TemplateName: "tpl", TemplateDigest: tplDigest},
		CreationOperationID: badRecOpID,
		State:               "cloning",
		Generation:          2,
		UnknownOutcome:      true,
		CurrentOperationID:  badRecOpID,
	}
	stopFailVMID, _ := store.NewID()
	stopFailCreateOpID, _ := store.NewID()
	stopFailVM := &store.RunnerVM{
		ID:                  stopFailVMID,
		RunnerVMInput:       store.RunnerVMInput{ScaleSetID: 7, JobID: "job-stop-timeout", WorkflowRunID: 2, WorkflowAttempt: 1, Repository: "bsikar/ra8-firmware", WorkflowRef: "refs/heads/main", CommitSHA: commitSHA, Provider: "proxmox", Location: "pve1", Scope: "ra8ci", Storage: "local-lvm", InstanceID: "9031", Name: "ra8-pve-9031", TemplateID: "9000", TemplateName: "tpl", TemplateDigest: tplDigest},
		CreationOperationID: stopFailCreateOpID,
		State:               "registered",
		Generation:          4,
		ExternalRunnerID:    501,
		ExternalRunnerName:  "runner-9031",
	}
	ledger.vms = append(ledger.vms, badRecVM, stopFailVM)
	ledger.ops[badRecOpID] = store.RunnerVMOperation{
		ID: badRecOpID, RunnerVMID: badRecVMID, Kind: "clone", FromState: "reserved", PendingState: "cloning", Generation: 2, Status: "unresolved", ProviderKind: store.ProviderKindTerraform,
	}

	vms := &tfQuarantineVMs{
		recErrByOp: map[string]error{
			badRecOpID: &provision.TerraformError{Kind: provision.TerraformErrorAuth, Command: "state", ExitCode: 1},
		},
		stopErrByID: map[string]error{
			"9031": &provision.TerraformError{Kind: provision.TerraformErrorTimeout, Command: "apply", ExitCode: -1, Err: context.DeadlineExceeded},
		},
		cloneErrByID: map[string]error{
			"9032": &provision.TerraformError{Kind: provision.TerraformErrorStateLock, Command: "apply", ExitCode: 1},
		},
	}

	var (
		eventsMu sync.Mutex
		events   []map[string]any
	)
	handler, err := NewHandler(Options{
		Actor:             "ra8-ci-controller",
		ScaleSetID:        7,
		Repository:        "bsikar/ra8-firmware",
		Provider:          "proxmox",
		Location:          "pve1",
		Scope:             "ra8ci",
		Storage:           "local-lvm",
		TemplateID:        "9000",
		TemplateName:      "tpl",
		TemplateDigest:    tplDigest,
		CleanupApprovalID: approvalID,
		InstanceIDs:       []string{"9030", "9031", "9032", "9033"},
		InstanceNames: map[string]string{
			"9030": "ra8-pve-9030",
			"9031": "ra8-pve-9031",
			"9032": "ra8-pve-9032",
			"9033": "ra8-pve-9033",
		},
		OnTerraformQuarantined: func(ev map[string]any) {
			eventsMu.Lock()
			defer eventsMu.Unlock()
			events = append(events, ev)
		},
	}, ledger, vms, quarantineTestMetadata{commit: commitSHA}, quarantineTestBootstrap{}, quarantineTestRunners{}, quarantineTestAdmission{})
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}

	stopErr := errors.New("stop poll loop")
	poll := 0
	client := &quarantineTestListenerClient{
		session: actionsscaleset.RunnerScaleSetSession{
			SessionID:      uuid.New(),
			RunnerScaleSet: &actionsscaleset.RunnerScaleSet{ID: 7},
			Statistics:     &actionsscaleset.RunnerScaleSetStatistic{},
		},
		getMessage: func(context.Context, int, int) (*actionsscaleset.RunnerScaleSetMessage, error) {
			poll++
			switch poll {
			case 1:
				// Completed event whose Stop fails with Terraform timeout,
				// plus an Assigned event whose Clone fails with state lock on 9032.
				return &actionsscaleset.RunnerScaleSetMessage{
					MessageID:  201,
					Statistics: &actionsscaleset.RunnerScaleSetStatistic{},
					JobCompletedMessages: []*actionsscaleset.JobCompleted{
						{
							JobMessageBase: actionsscaleset.JobMessageBase{
								MessageType:    "JobCompleted",
								JobID:          "job-stop-timeout",
								WorkflowRunID:  2,
								JobWorkflowRef: "refs/heads/main",
								OwnerName:      "bsikar",
								RepositoryName: "ra8-firmware",
								FinishTime:     time.Now().UTC(),
							},
							RunnerID:   501,
							RunnerName: "runner-9031",
							Result:     "succeeded",
						},
					},
					JobAssignedMessages: []*actionsscaleset.JobAssigned{
						{
							JobMessageBase: actionsscaleset.JobMessageBase{
								MessageType:     "JobAssigned",
								JobID:           "job-clone-lock",
								RunnerRequestID: 11,
								WorkflowRunID:   3,
								JobWorkflowRef:  "refs/heads/main",
								OwnerName:       "bsikar",
								RepositoryName:  "ra8-firmware",
							},
						},
					},
				}, nil
			case 2:
				// Subsequent healthy job on 9033 must still be dispatched and succeed.
				return &actionsscaleset.RunnerScaleSetMessage{
					MessageID:  202,
					Statistics: &actionsscaleset.RunnerScaleSetStatistic{},
					JobAssignedMessages: []*actionsscaleset.JobAssigned{
						{
							JobMessageBase: actionsscaleset.JobMessageBase{
								MessageType:     "JobAssigned",
								JobID:           "job-healthy-9033",
								RunnerRequestID: 12,
								WorkflowRunID:   4,
								JobWorkflowRef:  "refs/heads/main",
								OwnerName:       "bsikar",
								RepositoryName:  "ra8-firmware",
							},
						},
					},
				}, nil
			default:
				return nil, stopErr
			}
		},
	}

	inbox := &quarantineTestInbox{}
	ctrl, err := github.NewController(client, inbox, handler, quarantineTestAdmission{}, 7, 4, time.Minute)
	if err != nil {
		t.Fatalf("github.NewController() error = %v", err)
	}
	if err := ctrl.Run(context.Background()); !errors.Is(err, stopErr) {
		t.Fatalf("ctrl.Run() error = %v, want %v (controller must not crash on recoverable Terraform failures)", err, stopErr)
	}

	if !slices.Equal(inbox.marked, []int{201, 202}) {
		t.Fatalf("inbox.marked = %v, want [201 202]", inbox.marked)
	}
	if !badRecVM.UnknownOutcome {
		t.Fatal("badRecVM must remain quarantined (unknown_outcome=true)")
	}
	if !stopFailVM.UnknownOutcome || stopFailVM.State != "stopping" {
		t.Fatalf("stopFailVM = (UnknownOutcome=%v, State=%q), want (true, stopping)", stopFailVM.UnknownOutcome, stopFailVM.State)
	}
	lockVM, err := ledger.GetRunnerVMByJob(context.Background(), 7, "job-clone-lock")
	if err != nil {
		t.Fatalf("lookup job-clone-lock: %v", err)
	}
	if !lockVM.UnknownOutcome || lockVM.State != "cloning" {
		t.Fatalf("lockVM = (UnknownOutcome=%v, State=%q), want (true, cloning)", lockVM.UnknownOutcome, lockVM.State)
	}
	healthyVM, err := ledger.GetRunnerVMByJob(context.Background(), 7, "job-healthy-9033")
	if err != nil {
		t.Fatalf("lookup job-healthy-9033: %v", err)
	}
	if healthyVM.UnknownOutcome || healthyVM.InstanceID != "9033" {
		t.Fatalf("healthyVM = (UnknownOutcome=%v, InstanceID=%q), want (false, 9033)", healthyVM.UnknownOutcome, healthyVM.InstanceID)
	}

	eventsMu.Lock()
	defer eventsMu.Unlock()
	if len(events) != 3 {
		t.Fatalf("quarantine events = %d (%+v), want 3 (reconcile, completed, assigned)", len(events), events)
	}
	gotPhases := []string{
		events[0]["phase"].(string),
		events[1]["phase"].(string),
		events[2]["phase"].(string),
	}
	wantPhases := []string{"reconcile", "completed", "assigned"}
	if !slices.Equal(gotPhases, wantPhases) {
		t.Fatalf("quarantine phases = %v, want %v", gotPhases, wantPhases)
	}
}
