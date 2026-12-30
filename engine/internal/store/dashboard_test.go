// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

func TestNormalizeDashboardRepositories(t *testing.T) {
	got := normalizeDashboardRepositories([]string{" bsikar/ra8-firmware ", "", "bsikar/ra8-firmware", "bsikar/ra8-emulator", "   "})
	want := []string{"bsikar/ra8-firmware", "bsikar/ra8-emulator"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeDashboardRepositories = %v, want %v", got, want)
	}
	if empty := normalizeDashboardRepositories([]string{"", "   "}); len(empty) != 0 {
		t.Fatalf("expected empty slice for blank inputs, got %v", empty)
	}
}

func TestDashboardScopedStoreGuardsFailClosed(t *testing.T) {
	ctx := context.Background()
	var nilStore *Store
	emptyStore := &Store{}

	for _, st := range []*Store{nilStore, emptyStore} {
		if _, _, err := st.AuthorizeDashboardReadRepositories(ctx, []byte("cert")); !errors.Is(err, ErrDenied) {
			t.Fatalf("AuthorizeDashboardReadRepositories(nil/empty) err = %v, want ErrDenied", err)
		}
		if _, err := st.ListDashboardActiveVMsForRepositories(ctx, []string{"bsikar/ra8-firmware"}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ListDashboardActiveVMsForRepositories(nil/empty) err = %v, want ErrInvalid", err)
		}
		if _, err := st.ListDashboardRecentCompletedVMsForRepositories(ctx, 10, []string{"bsikar/ra8-firmware"}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ListDashboardRecentCompletedVMsForRepositories(nil/empty) err = %v, want ErrInvalid", err)
		}
		if _, err := st.ListDashboardProviderStatsForRepositories(ctx, []string{"bsikar/ra8-firmware"}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("ListDashboardProviderStatsForRepositories(nil/empty) err = %v, want ErrInvalid", err)
		}
	}
}
