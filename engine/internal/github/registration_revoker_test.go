// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

import (
	"context"
	"errors"
	"testing"
)

type stubRunnerRegistry struct {
	byName  map[string]RunnerIdentity
	byID    map[int]RunnerIdentity
	removed []int
}

func (s *stubRunnerRegistry) RunnerByName(_ context.Context, name string) (RunnerIdentity, bool, error) {
	r, ok := s.byName[name]
	return r, ok, nil
}

func (s *stubRunnerRegistry) RunnerByID(_ context.Context, id int) (RunnerIdentity, bool, error) {
	r, ok := s.byID[id]
	return r, ok, nil
}

func (s *stubRunnerRegistry) RemoveRunner(_ context.Context, id int) error {
	s.removed = append(s.removed, id)
	return nil
}

func TestMintedAzureProxmoxAndHyperVRunnerNames(t *testing.T) {
	wantTrue := []string{
		"runner-9001",
		"runner-9020",
		"runner-9032",
		"runner-az-fw-1",
		"runner-az-emu-2",
		"runner-hv-fw-01",
		"runner-hv-fw-02",
		"runner-hv-emu-01",
		"runner-hv-01",
		"runner-01",
		"ra8ci-123-1",
	}
	for _, name := range wantTrue {
		if !minted(name) {
			t.Errorf("Minted(%q) = false, want true", name)
		}
	}

	wantFalse := []string{
		"star",
		"star-hil",
		"my-host",
		"runner-foreign",
		"runner-hv-",
		"runner-az-",
	}
	for _, name := range wantFalse {
		if minted(name) {
			t.Errorf("Minted(%q) = true, want false", name)
		}
	}
}

func TestRegistrationRevokerRevokesHyperVAndConfiguredOwnedNames(t *testing.T) {
	reg := &stubRunnerRegistry{
		byName: map[string]RunnerIdentity{
			"runner-hv-fw-01": {ID: 8584, Name: "runner-hv-fw-01"},
			"runner-slot-1":   {ID: 8585, Name: "runner-slot-1"},
			"star-hil":        {ID: 7652, Name: "star-hil"},
		},
		byID: map[int]RunnerIdentity{
			8584: {ID: 8584, Name: "runner-hv-fw-01"},
			8585: {ID: 8585, Name: "runner-slot-1"},
			7652: {ID: 7652, Name: "star-hil"},
		},
	}

	rev, err := NewRegistrationRevoker(reg, WithOwnedRunnerNames("runner-slot-1", "", "invalid name!"))
	if err != nil {
		t.Fatalf("NewRegistrationRevoker() error = %v", err)
	}

	revoked, err := rev.Revoke(context.Background(), RunnerRef{ID: 8584, Name: "runner-hv-fw-01"})
	if err != nil || !revoked {
		t.Fatalf("Revoke(runner-hv-fw-01) = (%v, %v), want (true, nil)", revoked, err)
	}

	revoked, err = rev.Revoke(context.Background(), RunnerRef{ID: 8585, Name: "runner-slot-1"})
	if err != nil || !revoked {
		t.Fatalf("Revoke(runner-slot-1) = (%v, %v), want (true, nil)", revoked, err)
	}

	revoked, err = rev.Revoke(context.Background(), RunnerRef{ID: 7652, Name: "star-hil"})
	if !errors.Is(err, errForeignRunner) || revoked {
		t.Fatalf("Revoke(star-hil) = (%v, %v), want (false, ErrForeignRunner)", revoked, err)
	}

	revoked, err = rev.Revoke(context.Background(), RunnerRef{ID: 7652})
	if !errors.Is(err, errForeignRunner) || revoked {
		t.Fatalf("Revoke(id=7652) = (%v, %v), want (false, ErrForeignRunner)", revoked, err)
	}

	if len(reg.removed) != 2 || reg.removed[0] != 8584 || reg.removed[1] != 8585 {
		t.Fatalf("removed = %v, want [8584 8585]", reg.removed)
	}
}
