// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package scaleset is the engine's scale-set provider seam. The Provider
// interface and its value types are engine-owned and lab-agnostic; a lab
// adapter implements Provider behind it.
package scaleset

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Sentinels every provider shares. Adapters wrap or return these directly;
// callers match with errors.Is, never on wording.
var (
	ErrInvalid         = errors.New("invalid provider input")
	ErrDenied          = errors.New("provider access denied")
	ErrNotFound        = errors.New("provider VM not found")
	ErrConflict        = errors.New("provider VM identity conflict")
	ErrUnavailable     = errors.New("provider API unavailable")
	ErrSettling        = errors.New("provider state is still settling; retry after a short wait")
	ErrUnknownOutcome  = errors.New("provider mutation outcome unknown; reconcile before retry")
	ErrProtocol        = errors.New("invalid provider API response")
	ErrBillingDisabled = errors.New("provider billing disabled")
)

var (
	vmNamePattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	providerNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	instanceIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$`)
	resourcePartPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$`)
	userNamePattern     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)
)

// ValidVMName checks the storage format for a provider-approved instance or runner name.
func ValidVMName(name string) bool {
	return vmNamePattern.MatchString(name)
}

// ValidProviderName checks the lowercase registry key for a registered driver.
func ValidProviderName(name string) bool {
	return providerNamePattern.MatchString(name)
}

// ValidInstanceID checks the opaque provider identifier for a runner instance or template.
func ValidInstanceID(id string) bool {
	return instanceIDPattern.MatchString(id)
}

// ValidResourcePart checks a provider location, scope, storage, or network identifier.
func ValidResourcePart(part string) bool {
	return resourcePartPattern.MatchString(part)
}

// ValidUserName checks a guest login user name (Linux or Windows).
func ValidUserName(name string) bool {
	return userNamePattern.MatchString(name)
}

// ValidGuestOS reports whether a scale-set guest operating system is supported.
func ValidGuestOS(os string) bool {
	return os == "linux" || os == "windows"
}

// NormalizeAllowedGuestOS validates and normalizes an optional guest OS allowlist.
// A nil slice imposes no restriction; an explicit empty slice is rejected.
func NormalizeAllowedGuestOS(raw []string) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: allowed_guest_os must not be empty when specified", ErrInvalid)
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		osName := strings.ToLower(strings.TrimSpace(entry))
		if !ValidGuestOS(osName) {
			return nil, fmt.Errorf("%w: allowed_guest_os entry %q must be linux or windows", ErrInvalid, entry)
		}
		if seen[osName] {
			return nil, fmt.Errorf("%w: duplicate allowed_guest_os entry %q", ErrInvalid, osName)
		}
		seen[osName] = true
		out = append(out, osName)
	}
	return out, nil
}

// GuestOSAllowed reports whether guestOS is permitted by an allowlist.
// An empty allowlist imposes no restriction.
func GuestOSAllowed(guestOS string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	normalized := strings.ToLower(strings.TrimSpace(guestOS))
	for _, item := range allowed {
		if strings.ToLower(strings.TrimSpace(item)) == normalized {
			return true
		}
	}
	return false
}

// Provider is the scale-set seam: the guest lifecycle the scaler and reaper
// drive, regardless of which lab adapter implements it.
type Provider interface {
	Get(context.Context, Identity) (VM, error)
	Clone(context.Context, Action, CloneSpec) (Result, error)
	Start(context.Context, Action, Identity) (Result, error)
	Stop(context.Context, Action, Identity, IdleProof) (Result, error)
	Destroy(context.Context, Action, Identity, DestroyProof) (Result, error)
	Reconcile(context.Context, string, Identity, string, string) (Result, error)
}

// Identity is the exact instance reservation. The creation operation marker is
// written through the provider API and must match on every later observation.
type Identity struct {
	InstanceID          string
	Location            string
	Scope               string
	Storage             string
	Name                string
	Labels              map[string]string
	ReservationID       string
	CreationOperationID string
	RunID               string
}

// Action describes one durable external-operation intent. The caller must
// persist it before issuing a request; a prior attempt must be reconciled.
type Action struct {
	ID                 string
	PriorRequestIssued bool
}

// UnknownOutcomeError never authorizes a retry. ProviderTaskID is populated when the
// API accepted a mutation but its eventual result could not be verified.
type UnknownOutcomeError struct {
	OperationID    string
	ProviderTaskID string
	Cause          error
}

// VM is a verified observation, not proof that a particular request caused it.
type VM struct {
	Identity     Identity
	Status       string
	ConfigDigest string
	Protected    bool
	Locked       bool
	Lock         string
}

// Template is an independently read provider observation used before a
// Terraform clone/create. A ledger's recorded template identity is not proof that
// the configured source remains a protected, stopped template.
type Template struct {
	ID           string
	Location     string
	Scope        string
	Name         string
	Status       string
	Template     bool
	ConfigDigest string
}

// Result distinguishes an accepted/verified task from an already-satisfied
// state; callers must not record the latter as an executed external action.
type TerraformEvidence struct {
	Outcome              string
	PlanSHA256           string
	StateIdentitySHA256  string
	ReconciliationSHA256 string
	StateHasVM           bool
	VMAbsent             bool
	VMStatus             string
	ObservedAt           time.Time
}

// TerraformPreflightNoEffect proves no durable apply intent was committed.
type TerraformPreflightNoEffect struct {
	PlanSHA256          string
	StateIdentitySHA256 string
	ObservedAt          time.Time
}

type Result struct {
	VM                         *VM
	ProviderTaskID             string
	TerraformEvidence          *TerraformEvidence
	TerraformPreflightNoEffect *TerraformPreflightNoEffect
	AlreadySatisfied           bool
}

// CloneSpec selects an exact pre-reviewed source template, never an image URL.
type CloneSpec struct {
	Target         Identity
	TemplateID     string
	TemplateName   string
	TemplateDigest string
}

// IdleProof must come from a durable drain/capacity decision, not a guest.
// The client checks freshness but cannot prove GitHub will not assign a job.
type IdleProof struct {
	InstanceID    string
	ReservationID string
	EvidenceID    string
	ObservedAt    time.Time
	Drained       bool
	NoActiveJob   bool
}

// DestroyProof represents a separately reviewed cleanup decision. A
// provider DELETE can lack a digest/CAS parameter, so an operator must also enforce an
// exclusive reservation and reconcile any concurrent external mutation.
type DestroyProof struct {
	IdleProof
	ApprovalID           string
	ExpectedConfigDigest string
	RunnerDeregistered   bool
	StateReconciled      bool
}

func (e *UnknownOutcomeError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s (operation %s, task %s): %v", ErrUnknownOutcome, e.OperationID, e.ProviderTaskID, e.Cause)
}

func (e *UnknownOutcomeError) Unwrap() []error {
	if e == nil {
		return nil
	}
	if e.Cause == nil {
		return []error{ErrUnknownOutcome}
	}
	return []error{ErrUnknownOutcome, e.Cause}
}
