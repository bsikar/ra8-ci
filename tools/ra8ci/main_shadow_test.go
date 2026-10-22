// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/catalog"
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
	t.Setenv(github.EnvOwner, "bsikar")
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

func TestShadowCompareRendersAndPassesOnAgreement(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	input := `{"plane":[{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"success"}],` +
		`"actions":[{"job":"build","head_sha":"` + shadowCompareHead + `","conclusion":"success"}]}`

	var out bytes.Buffer
	if err := githubShadowCompare(strings.NewReader(input), &out); err != nil {
		t.Fatalf("agreeing comparison refused: %v", err)
	}
	page := out.String()
	if !strings.Contains(page, shadowCompareHead) || !strings.Contains(page, task) {
		t.Fatalf("page does not carry the commit and the task: %q", page)
	}
}

// A report that is not clean still renders, and the refusal comes after the
// page. A caller reading only the exit status must not be able to get a clean
// one from a report nobody could read.
func TestShadowCompareRendersBeforeReportingAnUncleanVerdict(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	cases := map[string]string{
		"conflicting":   `"success"`,
		"indeterminate": `""`,
	}
	for name, conclusion := range cases {
		t.Run(name, func(t *testing.T) {
			input := `{"plane":[{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"failure"}],` +
				`"actions":[{"job":"build","head_sha":"` + shadowCompareHead + `","conclusion":` + conclusion + `}]}`
			var out bytes.Buffer
			err := githubShadowCompare(strings.NewReader(input), &out)
			if err == nil || !strings.Contains(err.Error(), "not clean") {
				t.Fatalf("unclean comparison reported as clean: %v", err)
			}
			if !strings.Contains(out.String(), shadowCompareHead) {
				t.Fatalf("unclean comparison rendered nothing: %q", out.String())
			}
		})
	}
}

// A task the plane did not report is named after the page, never as a pairing.
// A selection that skipped it is a normal commit, not a gap in the evidence.
func TestShadowCompareNamesTheTasksThisCommitDidNotExercise(t *testing.T) {
	task := firstCatalogTask(t)
	loaded, err := catalog.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	names := loaded.Names()
	if len(names) < 2 {
		t.Skip("catalog carries fewer than two tasks")
	}
	other := names[1]
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile,
		writeCorrespondence(t, `{"`+task+`":"build","`+other+`":"test"}`))

	input := `{"plane":[{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"success"}],` +
		`"actions":[{"job":"build","head_sha":"` + shadowCompareHead + `","conclusion":"success"}]}`
	var out bytes.Buffer
	if err := githubShadowCompare(strings.NewReader(input), &out); err != nil {
		t.Fatalf("comparison refused: %v", err)
	}
	page := out.String()
	if !strings.Contains(page, "not exercised on this commit: "+other) {
		t.Fatalf("unexercised task not named: %q", page)
	}
	if strings.Count(page, other) != 1 {
		t.Fatalf("unexercised task appears as a pairing: %q", page)
	}
}

func TestShadowCompareRefusesInputItCannotReadAsOneCommit(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	pair := `{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"success"}`
	other := "89abcdef0123456789abcdef0123456789abcdef"
	cases := map[string]string{
		"not an object":      `[` + pair + `]`,
		"unknown field":      `{"plane":[` + pair + `],"runs":[]}`,
		"trailing document":  `{"plane":[` + pair + `]}{"plane":[]}`,
		"no plane outcomes":  `{"plane":[],"actions":[]}`,
		"uncovered task":     `{"plane":[{"task":"no-such-reviewed-task","head_sha":"` + shadowCompareHead + `","observed":"success"}]}`,
		"two commits":        `{"plane":[` + pair + `],"actions":[{"job":"build","head_sha":"` + other + `","conclusion":"success"}]}`,
		"unknown conclusion": `{"plane":[{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"melted"}]}`,
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			if err := githubShadowCompare(strings.NewReader(input), &out); err == nil {
				t.Fatalf("unreadable input accepted, wrote %q", out.String())
			}
		})
	}
}

func TestShadowCompareRefusesWhenCheckRunPublishingIsNotConfigured(t *testing.T) {
	t.Setenv(github.EnvCheckRunMode, "")
	os.Unsetenv(github.EnvCheckRunMode)
	t.Setenv(github.EnvShadowCorrespondenceFile, "")
	os.Unsetenv(github.EnvShadowCorrespondenceFile)

	var out bytes.Buffer
	err := githubShadowCompare(strings.NewReader(`{"plane":[]}`), &out)
	if err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("unconfigured comparison accepted: %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("refused comparison wrote output: %q", out.String())
	}
}

// The comparison is graded on what the plane observed, never on the mode it
// publishes under: an authoritative deployment grades the same evidence.
func TestShadowCompareGradesTheSameEvidenceInEitherMode(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	input := `{"plane":[{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"success"}],` +
		`"actions":[{"job":"build","head_sha":"` + shadowCompareHead + `","conclusion":"success"}]}`
	var shadow bytes.Buffer
	if err := githubShadowCompare(strings.NewReader(input), &shadow); err != nil {
		t.Fatalf("shadow comparison refused: %v", err)
	}
	t.Setenv(github.EnvCheckRunMode, "authoritative")
	var authoritative bytes.Buffer
	if err := githubShadowCompare(strings.NewReader(input), &authoritative); err != nil {
		t.Fatalf("authoritative comparison refused: %v", err)
	}
	if shadow.String() != authoritative.String() {
		t.Fatalf("mode changed the graded page:\n%q\n%q", shadow.String(), authoritative.String())
	}
}
