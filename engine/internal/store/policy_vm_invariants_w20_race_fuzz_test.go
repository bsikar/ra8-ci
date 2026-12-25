// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/demand"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestStorePrincipalsCloudSpendAndUnclaimedRace(t *testing.T) {
	for _, k := range principalKinds() {
		if !validPrincipalKind(k) {
			t.Errorf("validPrincipalKind(%q) = false", k)
		}
	}
	if validPrincipalKind("unknown") {
		t.Fatal("unknown principal kind accepted")
	}
	for _, p := range apiPermissions() {
		if !validAPIPermission(p) || len(grantRolesForPermission(p)) == 0 || len(principalKindsForPermission(p)) == 0 {
			t.Errorf("permission %q missing rules", p)
		}
	}
	if validAPIPermission("admin") {
		t.Fatal("unknown permission accepted")
	}
	if !clientAPIGrantAllowed(kindHuman, "observer", PermissionRead) ||
		!clientAPIGrantAllowed(kindGitHubApp, "submitter", PermissionSubmit) ||
		!clientAPIGrantAllowed(kindHuman, "terraform_state", permissionTerraformState) ||
		clientAPIGrantAllowed(kindAgent, "submitter", PermissionSubmit) ||
		clientAPIGrantAllowed(kindHuman, "observer", PermissionSubmit) ||
		clientAPIGrantAllowed("bogus", "operator", PermissionRead) {
		t.Fatal("unexpected clientAPIGrantAllowed matrix result")
	}

	opts := CloudGuardrailOptions{MaxCloudVMs: 8, HourlyCostUSD: 0.25, DailySpendCapUSD: 25, MonthlySpendCapUSD: 200}
	if !opts.Valid() || !opts.Enabled() || !opts.HasCaps() {
		t.Fatalf("valid CloudGuardrailOptions rejected: %+v", opts)
	}
	if (CloudGuardrailOptions{}).Enabled() || (CloudGuardrailOptions{HourlyCostUSD: 0.1}).HasCaps() {
		t.Fatal("unexpected Enabled/HasCaps for zero/rate-only opts")
	}
	for _, bad := range []CloudGuardrailOptions{
		{MaxCloudVMs: -1},
		{MaxCloudVMs: maxCloudVMsLimit + 1},
		{HourlyCostUSD: math.NaN()},
		{DailySpendCapUSD: math.Inf(1)},
		{MonthlySpendCapUSD: -1},
	} {
		if bad.Valid() {
			t.Errorf("invalid CloudGuardrailOptions accepted: %+v", bad)
		}
	}
	if !IsCloudProvider("azure") || !IsCloudProvider("gcp") || IsCloudProvider("proxmox") || IsCloudProvider("hyperv") || IsCloudProvider("") {
		t.Fatal("unexpected IsCloudProvider classification")
	}
	if got := roundUSD6(1.2345678); got != 1.234568 {
		t.Fatalf("roundUSD6 = %v", got)
	}

	if !ValidUnclaimedLease(DefaultUnclaimedLease) || ValidUnclaimedLease(time.Second) || ValidUnclaimedLease(48*time.Hour) {
		t.Fatal("unexpected ValidUnclaimedLease bounds")
	}
	if !ValidPostBootIdleTimeout(DefaultPostBootIdleTimeout) || ValidPostBootIdleTimeout(time.Second) || ValidPostBootIdleTimeout(48*time.Hour) {
		t.Fatal("unexpected ValidPostBootIdleTimeout bounds")
	}
	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	claimed := t0
	vmExp := RunnerVM{State: "registered", UnclaimedDeadline: t0.Add(-time.Second)}
	if !UnclaimedExpired(vmExp, t0) || !UnclaimedReservation(vmExp) || !UnclaimedGuestExists(vmExp) {
		t.Fatal("expired unclaimed VM predicates mismatch")
	}
	vmClaimed := RunnerVM{State: "registered", ClaimedAt: &claimed, UnclaimedDeadline: t0.Add(-time.Second)}
	if UnclaimedExpired(vmClaimed, t0) || UnclaimedReservation(vmClaimed) {
		t.Fatal("claimed VM must not be unclaimed")
	}
	if UnclaimedGuestExists(RunnerVM{State: "reserved"}) || UnclaimedGuestExists(RunnerVM{State: "released"}) {
		t.Fatal("reserved/released VM should not report guest exists")
	}

	if done, err := orphanRegisteredRelease(RunnerVM{State: "released"}, 1); err != nil || !done {
		t.Fatalf("orphanRegisteredRelease released = (%v, %v)", done, err)
	}
	if done, err := orphanRegisteredRelease(RunnerVM{State: "registered", ClaimedAt: &claimed, Generation: 3}, 3); err != nil || done {
		t.Fatalf("orphanRegisteredRelease ready = (%v, %v)", done, err)
	}
	for _, bad := range []RunnerVM{
		{State: "cloning", ClaimedAt: &claimed, Generation: 3},
		{State: "registered", Generation: 3},
		{State: "registered", ClaimedAt: &claimed, UnknownOutcome: true, Generation: 3},
		{State: "registered", ClaimedAt: &claimed, CleanupRequested: true, Generation: 3},
		{State: "registered", ClaimedAt: &claimed, Generation: 2},
	} {
		if _, err := orphanRegisteredRelease(bad, 3); !errors.Is(err, ErrConflict) {
			t.Errorf("orphanRegisteredRelease(%+v) = %v, want ErrConflict", bad, err)
		}
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = clientAPIGrantAllowed(kindHuman, "operator", PermissionSubmit)
			_ = opts.Valid()
			_ = UnclaimedExpired(vmExp, t0)
		}()
	}
	wg.Wait()
}

func TestStorePersistedArgsAttemptsStoreAndDemandRace(t *testing.T) {
	hilDef := &catalog.HILTask{BoardID: "ek-ra8d2", TimeoutSeconds: 120}
	paramTask := catalog.Task{
		Name:       "hil-smoke",
		ArgsSchema: catalog.ArgsSchema{Positional: []string{"board"}, Flags: []string{"mode"}},
		HIL:        hilDef,
	}
	goodPayload, err := json.Marshal(persistedArguments{
		Args:   []string{"ek-ra8d2", "--mode=fast"},
		Values: map[string]string{"board": "ek-ra8d2", "mode": "fast"},
		HIL:    hilDef,
	})
	if err != nil {
		t.Fatalf("marshal persistedArguments: %v", err)
	}
	if got, err := checkedPersistedArguments(goodPayload, paramTask); err != nil || len(got.Args) != 2 {
		t.Fatalf("checkedPersistedArguments valid = (%+v, %v)", got, err)
	}
	for _, raw := range []string{
		"",
		`{"unknown":1}`,
		string(goodPayload) + " trailing",
		`{"argv":["ek-ra8d2"],"values":{"board":"ek-ra8d2"}}`,
		`{"argv":["wrong"],"values":{"board":"ek-ra8d2"},"hil":{"board_id":"ek-ra8d2","timeout_seconds":120}}`,
	} {
		if _, err := checkedPersistedArguments([]byte(raw), paramTask); err == nil {
			t.Errorf("checkedPersistedArguments(%s) = nil, want error", raw)
		}
	}
	plainTask := catalog.Task{Name: "plain"}
	if err := checkPersistedBoardContract(nil, plainTask); err != nil {
		t.Fatalf("nil HIL on plain task = %v", err)
	}
	if err := checkPersistedBoardContract(hilDef, plainTask); err == nil {
		t.Fatal("expected error when plain task stores HIL contract")
	}
	otherHIL := &catalog.HILTask{BoardID: "fpb-ra8e1", TimeoutSeconds: 120}
	if err := checkPersistedBoardContract(otherHIL, paramTask); err == nil {
		t.Fatal("expected error when HIL contract drifted")
	}

	for _, st := range []string{"succeeded", "failed", "timed_out", "cancelled", "skipped"} {
		if !validStepState(st) {
			t.Errorf("validStepState(%q) = false", st)
		}
	}
	if validStepState("running") || validStepState("") {
		t.Fatal("invalid step state accepted")
	}
	aid, _ := NewID()
	zero := 0
	if !validAttemptResult(FinishAttemptInput{AttemptID: aid, ActorID: "a1", Result: "succeeded", ChildExitCode: &zero, EvidenceComplete: true}) {
		t.Fatal("valid succeeded attempt rejected")
	}
	if validAttemptResult(FinishAttemptInput{AttemptID: aid, ActorID: "a1", Result: "succeeded", ChildExitCode: &zero, EvidenceComplete: false}) {
		t.Fatal("incomplete evidence succeeded attempt accepted")
	}
	if !validAttemptResult(FinishAttemptInput{AttemptID: aid, ActorID: "a1", Result: "timed_out", HitDeadline: true}) {
		t.Fatal("valid timed_out attempt rejected")
	}
	if validAttemptResult(FinishAttemptInput{AttemptID: aid, ActorID: "a1", Result: "failed", HitDeadline: true}) ||
		validAttemptResult(FinishAttemptInput{AttemptID: "bad", ActorID: "a1", Result: "failed"}) {
		t.Fatal("invalid attempt result accepted")
	}
	if taskResultFor("succeeded", false) != "failed" || taskResultFor("succeeded", true) != "succeeded" || taskResultFor("cancelled", false) != "cancelled" {
		t.Fatal("unexpected taskResultFor results")
	}

	if !errors.Is(classifyMutationError(&pgconn.PgError{Code: "23505"}, "test"), ErrConflict) {
		t.Fatal("unique violation should map to ErrConflict")
	}
	if !errors.Is(classifyMutationError(errors.New("boom"), "test"), ErrUnavailable) {
		t.Fatal("generic error should map to ErrUnavailable")
	}
	if obj, ok := validObject(nil); !ok || string(obj) != "{}" {
		t.Fatalf("validObject(nil) = (%s, %v)", obj, ok)
	}
	if _, ok := validObject(json.RawMessage(`[]`)); ok {
		t.Fatal("array JSON unexpectedly accepted as object")
	}
	if _, ok := validObject(json.RawMessage(`{"k":1}`)); !ok {
		t.Fatal("object JSON rejected")
	}
	tid, _ := NewID()
	if !validHostFacts(StartAttemptInput{TaskID: tid, AgentID: aid, ActorID: "a1", Engine: "ra8-ci", HostCores: 4, HostRAMBytes: 1024, HostLoad: 0.5}) {
		t.Fatal("valid host facts rejected")
	}
	if validHostFacts(StartAttemptInput{TaskID: tid, ActorID: "a1", Engine: "ra8-ci", HostCores: 0, HostRAMBytes: 1024}) ||
		validLoad(math.NaN()) || validLoad(-0.1) || !validLoad(0) {
		t.Fatal("invalid host facts / load accepted")
	}

	t0 := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	ev1 := demand.Event{Phase: demand.PhaseQueued, ObservedAt: t0}
	ev2 := demand.Event{Phase: demand.PhaseCompleted, ObservedAt: t0.Add(time.Second)}
	if demandWrite(ev1, demand.Event{}, false) != demandAccepted {
		t.Fatal("new demand should be accepted")
	}
	if demandWrite(ev2, ev1, true) != demandSuperseded {
		t.Fatal("newer phase demand should supersede")
	}
	if demandWrite(ev1, ev2, true) != demandStale {
		t.Fatal("older phase demand should be stale")
	}
	if raw, err := demandLabels([]string{"linux", "x64"}); err != nil || string(raw) != `["linux","x64"]` {
		t.Fatalf("demandLabels = (%s, %v)", raw, err)
	}
	if nullableTime(time.Time{}) != nil || nullableTime(t0) == nil || nullableText("") != nil || nullableText("x") != "x" {
		t.Fatal("unexpected nullable helpers")
	}
}

func TestStoreTerraformStateBoardPeerAndYieldClockRace(t *testing.T) {
	rid, _ := NewID()
	if aad := terraformStateAAD(rid); !strings.Contains(string(aad), rid) {
		t.Fatalf("terraformStateAAD = %q", aad)
	}
	if key := lockStateKey(rid); !strings.HasSuffix(key, rid) {
		t.Fatalf("lockStateKey = %q", key)
	}
	goodLock := []byte(`{"ID":"0195b6a0-0000-7000-8000-000000000001","Operation":"OperationTypeApply","Who":"ci","Version":"1.9.0","Path":"state"}`)
	if lock, err := lockFromJSON(goodLock); err != nil || lock.Operation != "OperationTypeApply" {
		t.Fatalf("lockFromJSON valid = (%+v, %v)", lock, err)
	}
	for _, bad := range [][]byte{
		nil,
		[]byte(`{}`),
		[]byte(`{"ID":"bad id","Operation":"apply"}`),
		[]byte(`{"ID":"0195b6a0-0000-7000-8000-000000000001"}`),
	} {
		if _, err := lockFromJSON(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("lockFromJSON(%s) = %v, want ErrInvalid", bad, err)
		}
	}

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "board-peer"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	peer := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	if err := checkedBoardPeer(peer, "bsikar/ra8-ci", "ek-ra8d2", now); err != nil {
		t.Fatalf("checkedBoardPeer valid = %v", err)
	}
	if err := checkedBoardPeer(nil, "bsikar/ra8-ci", "ek-ra8d2", now); !errors.Is(err, ErrDenied) {
		t.Fatalf("nil peer = %v", err)
	}
	if err := checkedBoardPeer(peer, "bsikar/ra8-ci", "ek-ra8d2", now.Add(2*time.Hour)); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired peer = %v", err)
	}
	if !usableBoardLeaf(leaf, now) || usableBoardLeaf(leaf, now.Add(-2*time.Hour)) || usableBoardLeaf(leaf, now.Add(2*time.Hour)) {
		t.Fatal("unexpected usableBoardLeaf")
	}

	row := yieldSampleRow{LeaseID: rid, RequestedAt: now.Add(-10 * time.Second), NeutralAt: now.Add(-5 * time.Second)}
	if err := yieldSampleFitsTheClock(row, now); err != nil {
		t.Fatalf("valid yieldSampleFitsTheClock = %v", err)
	}
	if err := yieldSampleFitsTheClock(row, time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("zero now yieldSampleFitsTheClock = %v", err)
	}
	futureReq := row
	futureReq.RequestedAt = now.Add(board.MaxClockOffset + time.Minute)
	if err := yieldSampleFitsTheClock(futureReq, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("future requested yieldSampleFitsTheClock = %v", err)
	}
	futureNeu := row
	futureNeu.NeutralAt = now.Add(board.MaxClockOffset + time.Minute)
	if err := yieldSampleFitsTheClock(futureNeu, now); !errors.Is(err, ErrConflict) {
		t.Fatalf("future neutral yieldSampleFitsTheClock = %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = lockFromJSON(goodLock)
			_ = checkedBoardPeer(peer, "bsikar/ra8-ci", "ek-ra8d2", now)
			_ = yieldSampleFitsTheClock(row, now)
		}()
	}
	wg.Wait()
}

func FuzzStorePolicyLockAndArgsW20(f *testing.F) {
	f.Add("human", "operator", "read", `{"ID":"0195b6a0-0000-7000-8000-000000000001","Operation":"apply"}`, "azure")
	f.Add("agent", "submitter", "submit", `{}`, "proxmox")
	f.Add("", "", "", "", "")

	f.Fuzz(func(t *testing.T, kind, role, perm, rawLock, provider string) {
		_ = validPrincipalKind(kind)
		_ = validAPIPermission(perm)
		allowed := clientAPIGrantAllowed(kind, role, perm)
		if allowed && (!validPrincipalKind(kind) || !validAPIPermission(perm)) {
			t.Fatalf("clientAPIGrantAllowed accepted invalid kind/perm: %q %q %q", kind, role, perm)
		}
		_, _ = lockFromJSON([]byte(rawLock))
		_ = IsCloudProvider(provider)
		_, _ = validObject(json.RawMessage(rawLock))
	})
}
