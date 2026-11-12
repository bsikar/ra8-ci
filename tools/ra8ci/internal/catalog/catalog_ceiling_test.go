// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import (
	"errors"
	"strings"
	"testing"
)

func TestRepoSegmentBytesAtMaxAndOnePast(t *testing.T) {
	atLimit := strings.Repeat("r", maxRepoSegmentBytes)
	onePast := strings.Repeat("r", maxRepoSegmentBytes+1)

	bothAtLimit := atLimit + "/" + atLimit
	if err := ValidateStepDispatch(Step{Name: "clock", Program: "ra8ci:runner-clock", Args: []string{"--repo", bothAtLimit}}); err != nil {
		t.Fatalf("--repo with %d-byte owner and repo segments refused: %v", maxRepoSegmentBytes, err)
	}

	for name, bad := range map[string]string{
		"owner one past": onePast + "/" + atLimit,
		"repo one past":  atLimit + "/" + onePast,
	} {
		err := ValidateStepDispatch(Step{Name: "clock", Program: "ra8ci:runner-clock", Args: []string{"--repo", bad}})
		if !errors.Is(err, ErrInvalidCatalog) || !strings.Contains(err.Error(), "is not owner/repository") {
			t.Fatalf("%s (%d bytes): got %v, want owner/repository invalid-catalog error",
				name, maxRepoSegmentBytes+1, err)
		}
	}
}

func TestScriptPathBytesLiteralOnePastCeiling(t *testing.T) {
	atScript := strings.Repeat("s", MaxScriptPathBytes-len(ScriptPathSuffix)) + ScriptPathSuffix
	onePastScript := strings.Repeat("s", (MaxScriptPathBytes+1)-len(ScriptPathSuffix)) + ScriptPathSuffix
	if len(atScript) != MaxScriptPathBytes || !ValidScriptPath(atScript) {
		t.Fatalf("script path of %d bytes refused", MaxScriptPathBytes)
	}
	if len(onePastScript) != MaxScriptPathBytes+1 || ValidScriptPath(onePastScript) {
		t.Fatalf("script path of %d bytes accepted", MaxScriptPathBytes+1)
	}
}
