// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestGithubReapOrphansCommandValidation(t *testing.T) {
	var out bytes.Buffer
	if err := githubReapOrphansCommand(context.Background(), []string{"--max-age", "0s", "--config", "/tmp/x.json"}, nil, &out); err == nil || !strings.Contains(err.Error(), "positive") {
		t.Fatalf("expected positive max-age error, got %v", err)
	}
	if err := githubReapOrphansCommand(context.Background(), []string{"extra-positional"}, nil, &out); err == nil {
		t.Fatal("expected error for positional argument")
	}
	t.Setenv("RA8_CI_GITHUB_CONTROLLER_CONFIG_FILE", "")
	if err := githubReapOrphansCommand(context.Background(), nil, nil, &out); err == nil {
		t.Fatal("expected error when --config is omitted")
	}
}
