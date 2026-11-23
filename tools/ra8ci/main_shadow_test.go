// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/github"
)

// An absent mode is shadow at the command, not only inside the loader. This is
// the line an operator reads to answer "can this deployment block a merge".
func TestShadowConfigReportsShadowWhenTheModeIsUnset(t *testing.T) {
	task := firstCatalogTask(t)
	t.Setenv(github.EnvCheckRunMode, "")
	os.Unsetenv(github.EnvCheckRunMode)
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t, `{"`+task+`":"build"}`))

	var out bytes.Buffer
	if err := githubShadowConfig(&out); err != nil {
		t.Fatalf("shadow report refused: %v", err)
	}
	var report struct {
		Mode           string              `json:"mode"`
		MayBlockMerges bool                `json:"may_block_merges"`
		CatalogTasks   int                 `json:"catalog_tasks"`
		CoveredTasks   int                 `json:"covered_tasks"`
		Correspondence []map[string]string `json:"correspondence"`
		Uncovered      []string            `json:"uncovered_tasks"`
		Digest         string              `json:"catalog_digest"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("report is not JSON: %v: %q", err, out.String())
	}
	if report.Mode != "shadow" || report.MayBlockMerges {
		t.Fatalf("absent mode did not report a non-blocking shadow deployment: %+v", report)
	}
	if report.CoveredTasks != 1 || len(report.Correspondence) != 1 {
		t.Fatalf("one declared pair did not report as one: %+v", report)
	}
	if report.Correspondence[0]["task"] != task || report.Correspondence[0]["actions_job"] != "build" {
		t.Fatalf("declared pair not reported: %+v", report.Correspondence)
	}
	if report.Digest == "" {
		t.Fatal("report does not name the catalog it was checked against")
	}
	if report.CatalogTasks <= report.CoveredTasks {
		t.Fatalf("catalog reported as no larger than the declaration: %+v", report)
	}
	// Every task outside the declaration is named, because a plane
	// outcome the correspondence does not cover is refused, not dropped.
	if len(report.Uncovered) != report.CatalogTasks-report.CoveredTasks {
		t.Fatalf("uncovered tasks not fully named: %d of %d: %+v",
			len(report.Uncovered), report.CatalogTasks-report.CoveredTasks, report)
	}
	for _, name := range report.Uncovered {
		if name == task {
			t.Fatal("a covered task was reported as uncovered")
		}
	}
	if !sortedStrings(report.Uncovered) {
		t.Fatalf("uncovered tasks are not in a diffable order: %v", report.Uncovered)
	}
}

// An authoritative deployment says so in the same field, so the two are read
// from one place rather than inferred from the namespace.
func TestShadowConfigReportsAnAuthoritativeDeploymentAsBlocking(t *testing.T) {
	task := firstCatalogTask(t)
	t.Setenv(github.EnvCheckRunMode, "authoritative")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t, `{"`+task+`":"build"}`))

	var out bytes.Buffer
	if err := githubShadowConfig(&out); err != nil {
		t.Fatalf("shadow report refused: %v", err)
	}
	var report struct {
		Mode           string `json:"mode"`
		MayBlockMerges bool   `json:"may_block_merges"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("report is not JSON: %v", err)
	}
	if report.Mode != "authoritative" || !report.MayBlockMerges {
		t.Fatalf("authoritative deployment not reported as blocking: %+v", report)
	}
}

// The report speaks to nobody: it is configuration, not a publish. Pointing
// the scale-set variables at an address nothing listens on must not change the
// outcome, because nothing here opens a connection.
func TestShadowConfigPublishesNothing(t *testing.T) {
	task := firstCatalogTask(t)
	t.Setenv(github.EnvConfigURL, "https://127.0.0.1:1/")
	t.Setenv(github.EnvOwner, "fixture-owner")
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t, `{"`+task+`":"build"}`))

	var out bytes.Buffer
	if err := githubShadowConfig(&out); err != nil {
		t.Fatalf("shadow report refused: %v", err)
	}
	if !strings.Contains(out.String(), task) {
		t.Fatalf("report does not carry the declaration: %q", out.String())
	}
}

func sortedStrings(values []string) bool {
	for i := 1; i < len(values); i++ {
		if values[i-1] > values[i] {
			return false
		}
	}
	return true
}

// shadowCompareEnv configures a correspondence covering one real task and
// returns that task name.
func shadowCompareEnv(t *testing.T, job string) string {
	t.Helper()
	task := firstCatalogTask(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t, `{"`+task+`":"`+job+`"}`))
	return task
}

const shadowCompareHead = "0123456789abcdef0123456789abcdef01234567"
