// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestListCompletedGitHubJobIDsSQLQuotesLiterals(t *testing.T) {
	for _, want := range []string{
		"payload->'Completed'",
		"'[]'::jsonb",
		"jsonb_typeof(payload->'Completed')='array'",
		"elem->>'JobID'",
	} {
		if !strings.Contains(listCompletedGitHubJobIDsSQL, want) {
			t.Fatalf("listCompletedGitHubJobIDsSQL missing %q:\n%s", want, listCompletedGitHubJobIDsSQL)
		}
	}
}

func TestListCompletedGitHubJobIDsValidation(t *testing.T) {
	var s *Store
	if _, err := s.ListCompletedGitHubJobIDsForScaleSet(context.Background(), "5", []string{"j1"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil store err = %v, want ErrInvalid", err)
	}
	if _, err := (&Store{}).ListCompletedGitHubJobIDsForRepoScaleSet(context.Background(), "", "5", []string{"j1"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty repo err = %v, want ErrInvalid", err)
	}
}
