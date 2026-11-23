// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/github"
)

// publishCheckRunEnv configures a complete publishing environment covering one
// real catalog task, and returns that task name. The private key file does not
// exist: every test using this stops before a publisher is built, which is
// itself the pin that refusals come first.
func publishCheckRunEnv(t *testing.T) string {
	t.Helper()
	task := shadowCompareEnv(t, "build")
	t.Setenv(github.EnvCheckRunRepository, "ra8-firmware")
	t.Setenv(github.EnvAppClientID, "Iv1.0123456789abcdef")
	t.Setenv(github.EnvInstallationID, "94213")
	t.Setenv(github.EnvPrivateKeyFile, filepath.Join(t.TempDir(), "absent.pem"))
	t.Setenv(github.EnvOwner, "fixture-owner")
	return task
}

// planCheckRunsInput builds a one-task document for the planner.
func planCheckRunsInput(task, state, summary string) checkRunPublishInput {
	document := checkRunPublishInput{HeadSHA: shadowCompareHead}
	document.Runs = append(document.Runs, struct {
		Task    string `json:"task"`
		State   string `json:"state"`
		Summary string `json:"summary"`
	}{Task: task, State: state, Summary: summary})
	return document
}

func TestPublishCheckRunNeedsBothHalvesOfTheConfiguration(t *testing.T) {
	task := firstCatalogTask(t)
	t.Run("no correspondence", func(t *testing.T) {
		for _, name := range []string{github.EnvShadowCorrespondenceFile, github.EnvCheckRunMode, github.EnvCheckRunRepository} {
			t.Setenv(name, "")
			os.Unsetenv(name)
		}
		err := githubPublishCheckRuns(context.Background(), strings.NewReader("{}"), io.Discard)
		if err == nil || !strings.Contains(err.Error(), github.EnvShadowCorrespondenceFile) {
			t.Fatalf("error %v, want one naming %s", err, github.EnvShadowCorrespondenceFile)
		}
	})
	t.Run("no repository", func(t *testing.T) {
		t.Setenv(github.EnvCheckRunMode, "shadow")
		t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t, `{"`+task+`":"build"}`))
		t.Setenv(github.EnvCheckRunRepository, "")
		os.Unsetenv(github.EnvCheckRunRepository)

		err := githubPublishCheckRuns(context.Background(), strings.NewReader("{}"), io.Discard)
		if err == nil || !strings.Contains(err.Error(), github.EnvCheckRunRepository) {
			t.Fatalf("error %v, want one naming %s", err, github.EnvCheckRunRepository)
		}
	})
}

// A shadow deployment posts runs that cannot hold a pull request, and the
// observed conclusion still travels so the comparison can be made.
func TestPlannedRunsCarryTheDeploymentsMode(t *testing.T) {
	task := firstCatalogTask(t)
	correspondence, err := github.NewShadowCorrespondence(map[string]string{task: "build"}, []string{task})
	if err != nil {
		t.Fatalf("correspondence: %v", err)
	}
	document := planCheckRunsInput(task, "failed", "")

	shadow, err := planCheckRuns(github.ModeShadow, correspondence, document)
	if err != nil {
		t.Fatalf("plan shadow: %v", err)
	}
	if shadow[0].Run.Blocking() {
		t.Fatalf("a shadow run would hold a pull request: %+v", shadow[0].Run)
	}
	if shadow[0].Run.Observed != "failure" {
		t.Fatalf("observed %q, want failure", shadow[0].Run.Observed)
	}

	authoritative, err := planCheckRuns(github.ModeAuthoritative, correspondence, document)
	if err != nil {
		t.Fatalf("plan authoritative: %v", err)
	}
	if !authoritative[0].Run.Blocking() {
		t.Fatalf("an authoritative failure would not hold a pull request: %+v", authoritative[0].Run)
	}
	if shadow[0].Run.Name == authoritative[0].Run.Name {
		t.Fatalf("both modes published under one name: %q", shadow[0].Run.Name)
	}
}

// A blank summary publishes a check run a reviewer cannot act on, and a
// summary the caller wrote is theirs.
func TestPlannedSummaryFallsBackToTheFactsTheRunCarries(t *testing.T) {
	task := firstCatalogTask(t)
	correspondence, err := github.NewShadowCorrespondence(map[string]string{task: "build"}, []string{task})
	if err != nil {
		t.Fatalf("correspondence: %v", err)
	}

	planned, err := planCheckRuns(github.ModeShadow, correspondence, planCheckRunsInput(task, "succeeded", "  "))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	for _, want := range []string{task, "success", shadowCompareHead} {
		if !strings.Contains(planned[0].Summary, want) {
			t.Fatalf("composed summary %q does not carry %q", planned[0].Summary, want)
		}
	}

	planned, err = planCheckRuns(github.ModeShadow, correspondence, planCheckRunsInput(task, "succeeded", "ran on the bench"))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if planned[0].Summary != "ran on the bench" {
		t.Fatalf("summary %q, want the one the caller wrote", planned[0].Summary)
	}
}

// A check run cannot be taken back once GitHub has it, so a document with a
// bad outcome anywhere in it is refused whole.
func TestPlanRefusesTheWholeDocumentRatherThanPostingPartOfIt(t *testing.T) {
	task := firstCatalogTask(t)
	correspondence, err := github.NewShadowCorrespondence(map[string]string{task: "build"}, []string{task})
	if err != nil {
		t.Fatalf("correspondence: %v", err)
	}
	good := planCheckRunsInput(task, "succeeded", "").Runs[0]

	cases := map[string]checkRunPublishInput{
		"no outcomes":    {HeadSHA: shadowCompareHead},
		"uncovered task": planCheckRunsInput("a-task-no-correspondence-covers", "succeeded", ""),
		"unknown state":  planCheckRunsInput(task, "exploded", ""),
		"unfinished":     planCheckRunsInput(task, "running", ""),
		"short sha": {HeadSHA: "0123456", Runs: []struct {
			Task    string `json:"task"`
			State   string `json:"state"`
			Summary string `json:"summary"`
		}{good}},
		"task twice": {HeadSHA: shadowCompareHead, Runs: []struct {
			Task    string `json:"task"`
			State   string `json:"state"`
			Summary string `json:"summary"`
		}{good, good}},
	}
	for name, document := range cases {
		t.Run(name, func(t *testing.T) {
			planned, err := planCheckRuns(github.ModeShadow, correspondence, document)
			if err == nil {
				t.Fatalf("accepted %d runs", len(planned))
			}
			if planned != nil {
				t.Fatalf("a refused plan returned %d runs", len(planned))
			}
		})
	}
}

// The document is read and planned before a publisher exists, so a bad
// document is reported as a bad document rather than as a credential problem,
// and nothing reaches GitHub.
func TestPublishCheckRunRefusesTheDocumentBeforeBuildingAPublisher(t *testing.T) {
	task := publishCheckRunEnv(t)
	cases := map[string]string{
		"not an object":     `[]`,
		"unknown field":     `{"head_sha":"` + shadowCompareHead + `","commit":"x"}`,
		"trailing document": `{"head_sha":"` + shadowCompareHead + `","runs":[{"task":"` + task + `","state":"succeeded"}]} {}`,
		"no runs":           `{"head_sha":"` + shadowCompareHead + `"}`,
		"uncovered task":    `{"head_sha":"` + shadowCompareHead + `","runs":[{"task":"not-a-covered-task","state":"succeeded"}]}`,
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := githubPublishCheckRuns(context.Background(), strings.NewReader(input), &out)
			if err == nil {
				t.Fatal("a document that cannot be published was accepted")
			}
			if strings.Contains(err.Error(), "absent.pem") {
				t.Fatalf("the key was opened before the document was judged: %v", err)
			}
			if out.Len() != 0 {
				t.Fatalf("a refused publish wrote %q", out.String())
			}
		})
	}
}

// requiredChecksEnv declares a correspondence covering one catalog task and
// returns that task, so the gate plan has something to plan for.
func requiredChecksEnv(t *testing.T, mode string) string {
	t.Helper()
	task := firstCatalogTask(t)
	t.Setenv(github.EnvCheckRunMode, mode)
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t, `{"`+task+`":"build"}`))
	return task
}

func decodeRequiredChecks(t *testing.T, out *bytes.Buffer) map[string]any {
	t.Helper()
	var report map[string]any
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("report is not JSON: %v (%q)", err, out.String())
	}
	return report
}

func requiredCheckList(t *testing.T, report map[string]any, field string) []string {
	t.Helper()
	raw, present := report[field]
	if !present {
		t.Fatalf("report has no %q section", field)
	}
	values, ok := raw.([]any)
	if !ok {
		t.Fatalf("%q is %T, want a list", field, raw)
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		text, ok := value.(string)
		if !ok {
			t.Fatalf("%q carries %T, want a string", field, value)
		}
		out = append(out, text)
	}
	return out
}

func TestRequiredChecksPlansTheGateForTheCoveredTasks(t *testing.T) {
	task := requiredChecksEnv(t, "authoritative")
	var out bytes.Buffer
	if err := githubRequiredChecks(strings.NewReader(`{"required":[]}`), &out); err != nil {
		t.Fatalf("plan refused: %v", err)
	}
	report := decodeRequiredChecks(t, &out)
	add := requiredCheckList(t, report, "add")
	want := "ra8ci / " + task
	if len(add) != 1 || add[0] != want {
		t.Fatalf("add = %v, want [%s]", add, want)
	}
	if report["may_block_merges"] != true {
		t.Fatalf("may_block_merges = %v for an authoritative deployment", report["may_block_merges"])
	}
	if report["no_change"] != false {
		t.Fatalf("no_change = %v for a plan that adds a context", report["no_change"])
	}
}

// A shadow deployment plans no additions: a shadow run reports neutral whatever
// the task did, so a required check pointed at one is satisfied by a task that
// failed.
func TestRequiredChecksAddsNothingInShadowMode(t *testing.T) {
	requiredChecksEnv(t, "shadow")
	var out bytes.Buffer
	if err := githubRequiredChecks(strings.NewReader(`{"required":[]}`), &out); err != nil {
		t.Fatalf("plan refused: %v", err)
	}
	report := decodeRequiredChecks(t, &out)
	if add := requiredCheckList(t, report, "add"); len(add) != 0 {
		t.Fatalf("shadow plan adds %v", add)
	}
	if report["may_block_merges"] != false {
		t.Fatalf("may_block_merges = %v for a shadow deployment", report["may_block_merges"])
	}
	if report["no_change"] != true {
		t.Fatalf("no_change = %v for a shadow plan over an empty gate", report["no_change"])
	}
}

// The gate carries contexts this plane does not own. They are reported so the
// operator sees the whole list, and never proposed for removal.
func TestRequiredChecksLeavesForeignContextsAlone(t *testing.T) {
	requiredChecksEnv(t, "authoritative")
	var out bytes.Buffer
	input := `{"required":["CodeQL","build (ubuntu-latest)"]}`
	if err := githubRequiredChecks(strings.NewReader(input), &out); err != nil {
		t.Fatalf("plan refused: %v", err)
	}
	report := decodeRequiredChecks(t, &out)
	foreign := requiredCheckList(t, report, "foreign")
	if len(foreign) != 2 || foreign[0] != "CodeQL" || foreign[1] != "build (ubuntu-latest)" {
		t.Fatalf("foreign = %v", foreign)
	}
	if remove := requiredCheckList(t, report, "remove"); len(remove) != 0 {
		t.Fatalf("plan proposes removing %v, which it does not own", remove)
	}
}

// An empty section renders as [] rather than null, so two plans diff against
// each other instead of one of them missing a field.
func TestRequiredChecksRendersEmptySectionsAsLists(t *testing.T) {
	requiredChecksEnv(t, "authoritative")
	var out bytes.Buffer
	if err := githubRequiredChecks(strings.NewReader(`{"required":[]}`), &out); err != nil {
		t.Fatalf("plan refused: %v", err)
	}
	if strings.Contains(out.String(), "null") {
		t.Fatalf("report carries a null section: %q", out.String())
	}
	for _, field := range []string{"add", "remove", "keep", "foreign"} {
		requiredCheckList(t, decodeRequiredChecks(t, &out), field)
	}
}

func TestRequiredChecksRefusesInputItCannotRead(t *testing.T) {
	cases := map[string]string{
		"not an object":      `["ra8ci / build"]`,
		"unknown field":      `{"required":[],"contexts":[]}`,
		"trailing document":  `{"required":[]}{"required":[]}`,
		"padded context":     `{"required":[" CodeQL "]}`,
		"same context twice": `{"required":["CodeQL","CodeQL"]}`,
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			requiredChecksEnv(t, "authoritative")
			var out bytes.Buffer
			if err := githubRequiredChecks(strings.NewReader(input), &out); err == nil {
				t.Fatal("unreadable input accepted")
			}
			if out.Len() != 0 {
				t.Fatalf("a refused plan wrote %q", out.String())
			}
		})
	}
}

func TestRequiredChecksRefusesWhenCheckRunPublishingIsNotConfigured(t *testing.T) {
	t.Setenv(github.EnvCheckRunMode, "")
	os.Unsetenv(github.EnvCheckRunMode)
	t.Setenv(github.EnvShadowCorrespondenceFile, "")
	os.Unsetenv(github.EnvShadowCorrespondenceFile)

	var out bytes.Buffer
	if err := githubRequiredChecks(strings.NewReader(`{"required":[]}`), &out); err == nil {
		t.Fatal("planned a gate with nothing configured")
	}
	if out.Len() != 0 {
		t.Fatalf("a refused plan wrote %q", out.String())
	}
}

// The subcommand is dispatched by name, and an unknown one is refused before
// the environment is read.
func TestRequiredChecksIsDispatchedByName(t *testing.T) {
	if err := githubCommand(context.Background(), []string{"required-check"}); err == nil {
		t.Fatal("a misspelled subcommand was accepted")
	} else if !strings.Contains(err.Error(), "required-checks") {
		t.Fatalf("usage does not name the subcommand: %v", err)
	}
}

// gateEnv configures a deployment that could read a gate, with a private key
// file that does not exist: every test below is refused before a reader is
// built, so none of them speaks to GitHub.
func gateEnv(t *testing.T) {
	t.Helper()
	publishCheckRunEnv(t)
}

// The document `gate` writes is the document `required-checks` reads, with no
// extra field. required-checks refuses a field it does not know, so an echoed
// branch name would break the pipe this command exists for.
func TestTheGateDocumentIsExactlyWhatRequiredChecksReads(t *testing.T) {
	var gateOutput bytes.Buffer
	encoder := json.NewEncoder(&gateOutput)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(requiredCheckInput{Required: emptyWhenNil([]string{"CodeQL"})}); err != nil {
		t.Fatalf("encode gate document: %v", err)
	}
	if strings.Contains(gateOutput.String(), "branch") {
		t.Fatalf("the gate document carries a field required-checks does not read: %q", gateOutput.String())
	}

	requiredChecksEnv(t, "authoritative")
	var plan bytes.Buffer
	if err := githubRequiredChecks(strings.NewReader(gateOutput.String()), &plan); err != nil {
		t.Fatalf("required-checks refused the gate document: %v", err)
	}
	if !strings.Contains(plan.String(), "CodeQL") {
		t.Fatalf("the planned gate lost the context it was given: %q", plan.String())
	}
}

// The branch is named, never defaulted: a default would read some other
// branch's protection and report it as the gate.
func TestGateRefusesADocumentThatNamesNoBranch(t *testing.T) {
	for name, input := range map[string]string{
		"empty object":      `{}`,
		"empty branch":      `{"branch":""}`,
		"not an object":     `["main"]`,
		"unknown field":     `{"ref":"main"}`,
		"trailing document": `{"branch":"main"}{"branch":"dev"}`,
	} {
		t.Run(name, func(t *testing.T) {
			gateEnv(t)
			var out bytes.Buffer
			if err := githubGate(context.Background(), strings.NewReader(input), &out); err == nil {
				t.Fatal("document was accepted")
			}
			if out.Len() != 0 {
				t.Fatalf("a refused read wrote %q", out.String())
			}
		})
	}
}
