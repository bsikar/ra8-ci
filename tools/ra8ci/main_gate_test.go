// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/github"
)

// A deployment that cannot say which repository's gate it means is refused
// before anything is read, naming the variable that is missing.
func TestGateNeedsBothHalvesOfTheConfiguration(t *testing.T) {
	t.Run("no correspondence", func(t *testing.T) {
		var out bytes.Buffer
		err := githubGate(context.Background(), strings.NewReader(`{"branch":"main"}`), &out)
		if err == nil || !strings.Contains(err.Error(), github.EnvShadowCorrespondenceFile) {
			t.Fatalf("returned %v, want the correspondence variable named", err)
		}
		if out.Len() != 0 {
			t.Fatalf("a refused read wrote %q", out.String())
		}
	})
	t.Run("no repository", func(t *testing.T) {
		shadowCompareEnv(t, "build")
		var out bytes.Buffer
		err := githubGate(context.Background(), strings.NewReader(`{"branch":"main"}`), &out)
		if err == nil || !strings.Contains(err.Error(), github.EnvCheckRunRepository) {
			t.Fatalf("returned %v, want the repository variable named", err)
		}
		if out.Len() != 0 {
			t.Fatalf("a refused read wrote %q", out.String())
		}
	})
}

// The document is read before a reader exists, so a bad document is reported
// as a bad document rather than as a credential problem. The key file these
// tests name does not exist, so reaching the reader is itself the failure.
func TestGateReadsTheDocumentBeforeBuildingAReader(t *testing.T) {
	gateEnv(t)
	var out bytes.Buffer
	err := githubGate(context.Background(), strings.NewReader(`{"branch":"main"}`), &out)
	if err == nil {
		t.Fatal("a reader was built from a key file that does not exist")
	}
	if strings.Contains(err.Error(), "read the branch to report") {
		t.Fatalf("a readable document was reported as a document problem: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("a refused read wrote %q", out.String())
	}
}

// gate is dispatched by name like every other subcommand, and a near miss is
// refused with a usage line naming the real one.
func TestGateIsDispatchedByName(t *testing.T) {
	err := githubCommand(context.Background(), []string{"gates"})
	if err == nil || !strings.Contains(err.Error(), "gate") {
		t.Fatalf("github gates returned %v", err)
	}
}
