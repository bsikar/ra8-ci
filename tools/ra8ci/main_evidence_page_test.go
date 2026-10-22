// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/github"
)

// Settled evidence writes both new fields as empty lists rather than leaving
// a reader to tell a missing field from an answer of none.
func TestSettledShadowEvidenceWritesEmptyUnjudgedAndShortfallLists(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	var out bytes.Buffer
	if err := githubShadowEvidence(strings.NewReader(shadowEvidenceInputDocument(1,
		shadowEvidenceCommit(task, evidenceHeadOne, "success", "success"))), &out); err != nil {
		t.Fatalf("githubShadowEvidence: %v", err)
	}
	report := decodeShadowEvidence(t, out.String())
	shortfall, ok := report["shortfall"].([]any)
	if !ok {
		t.Fatalf("shortfall %v is not a list", report["shortfall"])
	}
	if len(shortfall) != 0 {
		t.Fatalf("shortfall %v, want none on settled evidence", shortfall)
	}
	tasks, _ := report["tasks"].([]any)
	first, _ := tasks[0].(map[string]any)
	ungraded, ok := first["indeterminate_commits"].([]any)
	if !ok {
		t.Fatalf("indeterminate_commits %v is not a list", first["indeterminate_commits"])
	}
	if len(ungraded) != 0 {
		t.Fatalf("indeterminate_commits %v, want none", ungraded)
	}
}

// The page and the document are the same answer written two ways. An operator
// reading a page that says a task is ready while the gate reads a document
// saying it is not has been given two facts and no way to tell which the
// decision was made on.
func TestTheEvidencePageAndTheEvidenceDocumentAgree(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	document := shadowEvidenceInputDocument(2,
		shadowEvidenceCommit(task, evidenceHeadOne, "success", "success"),
		shadowEvidenceCommit(task, evidenceHeadTwo, "success", "success"))

	var asDocument, asPage bytes.Buffer
	if err := githubShadowEvidence(strings.NewReader(document), &asDocument); err != nil {
		t.Fatalf("settled evidence returned %v", err)
	}
	if err := githubEvidencePage(strings.NewReader(document), &asPage); err != nil {
		t.Fatalf("settled evidence page returned %v", err)
	}
	report := decodeShadowEvidence(t, asDocument.String())
	if report["settled"] != true {
		t.Fatalf("settled %v, want true", report["settled"])
	}
	page := asPage.String()
	if !strings.Contains(page, "every compared task is ready") {
		t.Fatalf("the page does not agree with the document:\n%s", page)
	}
	if !strings.Contains(page, "threshold 2") || !strings.Contains(page, task) {
		t.Fatalf("the page does not name what it answered for:\n%s", page)
	}
}

// The page is written before the verdict is returned, the same rule the
// document writer follows: a caller reading only the exit status must not be
// able to get a settled one from an answer nobody could read.
func TestTheEvidencePageIsWrittenBeforeReportingItIsUnsettled(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	var out bytes.Buffer
	err := githubEvidencePage(strings.NewReader(shadowEvidenceInputDocument(1,
		shadowEvidenceCommit(task, evidenceHeadOne, "failure", "success"))), &out)
	if err == nil {
		t.Fatal("a conflict returned no error")
	}
	page := out.String()
	if !strings.Contains(page, "holds the required checks: 1 disagreed with Actions") {
		t.Fatalf("the page does not state the hold:\n%s", page)
	}
	if !strings.Contains(page, "disagreed on: "+evidenceHeadOne) {
		t.Fatalf("the page does not name the commit to go back to:\n%s", page)
	}
}

// A task short of the threshold is chased through the pull requests it was
// never judged on, so the page has to name them and say how far short it is.
func TestTheEvidencePageNamesTheShortfallAndItsCommits(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	var out bytes.Buffer
	err := githubEvidencePage(strings.NewReader(shadowEvidenceInputDocument(3,
		shadowEvidenceCommit(task, evidenceHeadOne, "success", "success"),
		shadowEvidenceCommit(task, evidenceHeadTwo, "success", ""))), &out)
	if err == nil {
		t.Fatal("an unsettled page returned no error")
	}
	page := out.String()
	if !strings.Contains(page, "graded on 1, 2 more needed") {
		t.Fatalf("the shortfall is not on the page:\n%s", page)
	}
	if !strings.Contains(page, "never judged on: "+evidenceHeadTwo) {
		t.Fatalf("the unjudged commit is not named:\n%s", page)
	}
}

// A task the commit did not exercise is not a pairing and must not read as
// one, the githubShadowCompare convention: it is named after the page.
func TestTheEvidencePageNamesWhatACommitDidNotExercise(t *testing.T) {
	exercised, skipped := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t,
		`{"`+exercised+`":"build","`+skipped+`":"lint"}`))

	var out bytes.Buffer
	// The evidence settles: a task no commit exercised is not evidence for
	// that task and is not accumulated as any, so it does not hold the
	// answer. It is still named, because a task that reads as
	// under-observed has to be explainable without going back to the
	// inputs.
	if err := githubEvidencePage(strings.NewReader(shadowEvidenceInputDocument(1,
		shadowEvidenceCommit(exercised, evidenceHeadOne, "success", "success"))), &out); err != nil {
		t.Fatalf("settled evidence page returned %v", err)
	}
	page := out.String()
	if !strings.Contains(page, "not exercised on "+evidenceHeadOne+": "+skipped) {
		t.Fatalf("the unexercised task is not named:\n%s", page)
	}
	// It is named AFTER the page, never as a pairing inside it.
	if strings.Index(page, "not exercised on") < strings.Index(page, "ready (may move)") {
		t.Fatalf("the unexercised task is folded into the pairings:\n%s", page)
	}
}

// Every commit that skipped a task is named, not just the first. The evidence
// is plural by construction and a reader working out why a task reads as
// under-observed needs the whole list, not a sample of it.
func TestTheEvidencePageNamesEveryCommitThatSkippedATask(t *testing.T) {
	exercised, skipped := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t,
		`{"`+exercised+`":"build","`+skipped+`":"lint"}`))

	var out bytes.Buffer
	if err := githubEvidencePage(strings.NewReader(shadowEvidenceInputDocument(1,
		shadowEvidenceCommit(exercised, evidenceHeadOne, "success", "success"),
		shadowEvidenceCommit(exercised, evidenceHeadTwo, "success", "success"))), &out); err != nil {
		t.Fatalf("settled evidence page returned %v", err)
	}
	page := out.String()
	for _, head := range []string{evidenceHeadOne, evidenceHeadTwo} {
		if !strings.Contains(page, "not exercised on "+head+": "+skipped) {
			t.Fatalf("%s is not named as having skipped %s:\n%s", head, skipped, page)
		}
	}
}

// The document and the page are written from one per-commit record, so they
// cannot disagree about what a commit exercised. They used to share it as a
// map whose keys the page recovered with an unchecked assertion: a renamed
// key left the document intact and dropped the whole section off the page,
// which is the one failure that makes thin evidence look broad.
func TestTheDocumentAndThePageAgreeOnWhatEachCommitSkipped(t *testing.T) {
	exercised, skipped := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t,
		`{"`+exercised+`":"build","`+skipped+`":"lint"}`))
	input := shadowEvidenceInputDocument(1,
		shadowEvidenceCommit(exercised, evidenceHeadOne, "success", "success"),
		shadowEvidenceCommit(exercised, evidenceHeadTwo, "success", "success"))

	var document bytes.Buffer
	if err := githubShadowEvidence(strings.NewReader(input), &document); err != nil {
		t.Fatalf("githubShadowEvidence: %v", err)
	}
	var page bytes.Buffer
	if err := githubEvidencePage(strings.NewReader(input), &page); err != nil {
		t.Fatalf("githubEvidencePage: %v", err)
	}

	report := decodeShadowEvidence(t, document.String())
	commits, _ := report["commits"].([]any)
	if len(commits) != 2 {
		t.Fatalf("commits %v, want two", report["commits"])
	}
	named := 0
	for _, entry := range commits {
		commit, _ := entry.(map[string]any)
		head, _ := commit["head_sha"].(string)
		names, _ := commit["not_exercised"].([]any)
		if _, ok := commit["comparisons"].(float64); !ok {
			t.Fatalf("comparisons %v on %s is not a number", commit["comparisons"], head)
		}
		if len(names) == 0 {
			if strings.Contains(page.String(), "not exercised on "+head) {
				t.Fatalf("%s skipped nothing in the document and is named on the page:\n%s",
					head, page.String())
			}
			continue
		}
		named++
		for _, name := range names {
			task, _ := name.(string)
			if !strings.Contains(page.String(), "not exercised on "+head+": "+task) {
				t.Fatalf("%s skipped %s in the document and the page does not say so:\n%s",
					head, task, page.String())
			}
		}
	}
	if named == 0 {
		t.Fatal("no commit skipped a task, so the two writers were never compared")
	}
}

// A task no accumulated commit paired carries no evidence at all, so it is in
// none of ready/conflicting/insufficient and the answer can settle without it
// ever having been compared. That is the mistake the accumulation opens by
// naming, and it is stated once rather than once per commit.
func TestTheAnswerNamesACoveredTaskNoCommitExercised(t *testing.T) {
	exercised, skipped := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t,
		`{"`+exercised+`":"build","`+skipped+`":"lint"}`))
	input := shadowEvidenceInputDocument(1,
		shadowEvidenceCommit(exercised, evidenceHeadOne, "success", "success"),
		shadowEvidenceCommit(exercised, evidenceHeadTwo, "success", "success"))

	var document bytes.Buffer
	if err := githubShadowEvidence(strings.NewReader(input), &document); err != nil {
		t.Fatalf("githubShadowEvidence: %v", err)
	}
	report := decodeShadowEvidence(t, document.String())
	// The answer settles: the task it never compared is not evidence
	// against anything, and this command does not fail over it.
	if report["settled"] != true {
		t.Fatalf("settled %v, want true", report["settled"])
	}
	never, _ := report["never_exercised"].([]any)
	if len(never) != 1 || never[0] != skipped {
		t.Fatalf("never_exercised %v, want [%s]", report["never_exercised"], skipped)
	}

	var page bytes.Buffer
	if err := githubEvidencePage(strings.NewReader(input), &page); err != nil {
		t.Fatalf("githubEvidencePage: %v", err)
	}
	if !strings.Contains(page.String(), "never exercised on any commit: "+skipped) {
		t.Fatalf("the never-exercised task is not named on the page:\n%s", page.String())
	}
	// Once, as a set. The per-commit lines carry the same fact and the
	// summary is not one of them.
	if got := strings.Count(page.String(), "never exercised on any commit"); got != 1 {
		t.Fatalf("the summary appears %d times, want once:\n%s", got, page.String())
	}
}

// A task exercised somewhere is not a gap in the collection, however many
// other commits skipped it. The question is whether the accumulation holds
// any evidence for it, not whether every commit produced some.
func TestATaskExercisedOnOneCommitIsNotNeverExercised(t *testing.T) {
	first, second := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t,
		`{"`+first+`":"build","`+second+`":"lint"}`))
	// Each commit exercises one of the two, so each skips the other and
	// neither is a gap. shadowEvidenceCommit always names the "build"
	// job, so the second commit is written out with its own.
	secondCommit := `{"plane":[{"task":"` + second + `","head_sha":"` + evidenceHeadTwo +
		`","observed":"success"}],` +
		`"actions":[{"job":"lint","head_sha":"` + evidenceHeadTwo + `","conclusion":"success"}]}`
	input := shadowEvidenceInputDocument(1,
		shadowEvidenceCommit(first, evidenceHeadOne, "success", "success"),
		secondCommit)

	var document bytes.Buffer
	if err := githubShadowEvidence(strings.NewReader(input), &document); err != nil {
		t.Fatalf("githubShadowEvidence: %v", err)
	}
	report := decodeShadowEvidence(t, document.String())
	never, _ := report["never_exercised"].([]any)
	if len(never) != 0 {
		t.Fatalf("never_exercised %v, want empty", report["never_exercised"])
	}
	if strings.Contains(document.String(), "null") {
		t.Fatalf("report carries a null field:\n%s", document.String())
	}

	var page bytes.Buffer
	if err := githubEvidencePage(strings.NewReader(input), &page); err != nil {
		t.Fatalf("githubEvidencePage: %v", err)
	}
	// The line is omitted rather than written empty: a summary that says
	// nothing on every clean run teaches a reader to skip it.
	if strings.Contains(page.String(), "never exercised on any commit") {
		t.Fatalf("the summary is written with nothing to say:\n%s", page.String())
	}
	// The per-commit lines still carry what each one skipped.
	if !strings.Contains(page.String(), "not exercised on "+evidenceHeadOne+": "+second) {
		t.Fatalf("the per-commit coverage is gone:\n%s", page.String())
	}
}

// The document says which configuration produced the answer; the page is read
// while deciding whether a task may gate, and a digest is not part of that
// decision.
func TestTheEvidencePageLeavesTheDigestToTheDocument(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	document := shadowEvidenceInputDocument(1,
		shadowEvidenceCommit(task, evidenceHeadOne, "success", "success"))
	var asDocument, asPage bytes.Buffer
	if err := githubShadowEvidence(strings.NewReader(document), &asDocument); err != nil {
		t.Fatalf("settled evidence returned %v", err)
	}
	if err := githubEvidencePage(strings.NewReader(document), &asPage); err != nil {
		t.Fatalf("settled evidence page returned %v", err)
	}
	digest, _ := decodeShadowEvidence(t, asDocument.String())["catalog_digest"].(string)
	if digest == "" {
		t.Fatal("the document carries no catalog digest")
	}
	if strings.Contains(asPage.String(), digest) {
		t.Fatalf("the digest is on the page:\n%s", asPage.String())
	}
}

// A document the reader refuses is refused the same way by both writers, and
// neither writes anything first.
func TestTheEvidencePageRefusesWhatTheDocumentRefuses(t *testing.T) {
	shadowCompareEnv(t, "build")
	for _, testCase := range []struct {
		name  string
		input string
	}{
		{"no threshold", `{"commits":[]}`},
		{"no commits", `{"threshold":1,"commits":[]}`},
		{"trailing content", `{"threshold":1,"commits":[]} {}`},
		{"unknown field", `{"threshold":1,"commits":[],"required":["build"]}`},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := githubEvidencePage(strings.NewReader(testCase.input), &out); err == nil {
				t.Fatal("an unreadable document was accepted")
			}
			if out.Len() != 0 {
				t.Fatalf("a refused document wrote a page anyway:\n%s", out.String())
			}
		})
	}
}

// A covered task this commit did not exercise that Actions did conclude is
// named on its own line. "Not exercised" reads as nothing to see here, and the
// other side having failed the job is the news.
func TestShadowCompareNamesATaskActionsJudgedWithoutARun(t *testing.T) {
	task, other := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile,
		writeCorrespondence(t, `{"`+task+`":"build","`+other+`":"test"}`))

	input := `{"plane":[{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"success"}],` +
		`"actions":[{"job":"build","head_sha":"` + shadowCompareHead + `","conclusion":"success"},` +
		`{"job":"test","head_sha":"` + shadowCompareHead + `","conclusion":"failure"}]}`
	var out bytes.Buffer
	if err := githubShadowCompare(strings.NewReader(input), &out); err != nil {
		t.Fatalf("comparison refused: %v", err)
	}
	page := out.String()
	if !strings.Contains(page, "judged by Actions without a run on this side: "+other+" (test: failure)") {
		t.Fatalf("judged task not named: %q", page)
	}
	// Both facts are true and both are said: it was not exercised here,
	// and the other side judged it anyway.
	if !strings.Contains(page, "not exercised on this commit: "+other) {
		t.Fatalf("judged task dropped from the unexercised line: %q", page)
	}
}

// The judgement is reported, never graded. A verdict compared against nothing
// observed would manufacture agreement or conflict out of an absence, so a
// failing job for a task this side did not run leaves the comparison clean and
// the task out of the pairings.
func TestATaskJudgedWithoutARunIsNeverAPairing(t *testing.T) {
	task, other := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile,
		writeCorrespondence(t, `{"`+task+`":"build","`+other+`":"test"}`))

	input := `{"plane":[{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"success"}],` +
		`"actions":[{"job":"build","head_sha":"` + shadowCompareHead + `","conclusion":"success"},` +
		`{"job":"test","head_sha":"` + shadowCompareHead + `","conclusion":"failure"}]}`
	var out bytes.Buffer
	if err := githubShadowCompare(strings.NewReader(input), &out); err != nil {
		t.Fatalf("a judgement without a run moved the verdict: %v", err)
	}
	if count := strings.Count(out.String(), other); count != 2 {
		t.Fatalf("judged task named %d times, want the unexercised line and the judged line: %q",
			count, out.String())
	}
}

// An unexercised task the Actions side stated no outcome for is not named as
// judged. An unfinished job and a job whose outcome was lost are not news.
func TestAnUnexercisedTaskActionsSaidNothingAboutIsNotNamedAsJudged(t *testing.T) {
	task, other := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile,
		writeCorrespondence(t, `{"`+task+`":"build","`+other+`":"test"}`))

	cases := map[string]string{
		"no job reported": ``,
		"job unfinished":  `,{"job":"test","head_sha":"` + shadowCompareHead + `","conclusion":""}`,
		"outcome lost":    `,{"job":"test","head_sha":"` + shadowCompareHead + `","conclusion":"stale"}`,
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			input := `{"plane":[{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"success"}],` +
				`"actions":[{"job":"build","head_sha":"` + shadowCompareHead + `","conclusion":"success"}` + extra + `]}`
			var out bytes.Buffer
			if err := githubShadowCompare(strings.NewReader(input), &out); err != nil {
				t.Fatalf("comparison refused: %v", err)
			}
			page := out.String()
			if strings.Contains(page, "judged by Actions") {
				t.Fatalf("a task nothing was stated about was named as judged: %q", page)
			}
			if !strings.Contains(page, "not exercised on this commit: "+other) {
				t.Fatalf("unexercised task not named: %q", page)
			}
		})
	}
}

// The Actions conclusion is given as Actions stated it. A skipped job and a
// failed one are different news, and collapsing them into "judged" would leave
// the one worth acting on indistinguishable from the one that is routine.
func TestThePageGivesTheConclusionForAnUnrunTaskVerbatim(t *testing.T) {
	task, other := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile,
		writeCorrespondence(t, `{"`+task+`":"build","`+other+`":"test"}`))

	for _, conclusion := range []string{"success", "failure", "cancelled", "skipped", "timed_out", "neutral", "action_required"} {
		t.Run(conclusion, func(t *testing.T) {
			input := `{"plane":[{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"success"}],` +
				`"actions":[{"job":"build","head_sha":"` + shadowCompareHead + `","conclusion":"success"},` +
				`{"job":"test","head_sha":"` + shadowCompareHead + `","conclusion":"` + conclusion + `"}]}`
			var out bytes.Buffer
			if err := githubShadowCompare(strings.NewReader(input), &out); err != nil {
				t.Fatalf("comparison refused: %v", err)
			}
			want := "judged by Actions without a run on this side: " + other + " (test: " + conclusion + ")"
			if !strings.Contains(out.String(), want) {
				t.Fatalf("conclusion %q not given verbatim: %q", conclusion, out.String())
			}
		})
	}
}

// An ordinary commit says nothing about judgements without a run. A line that
// appears on every clean page teaches a reader to skip it.
func TestAnOrdinaryComparisonNamesNoJudgementWithoutARun(t *testing.T) {
	task := shadowCompareEnv(t, "build")
	input := `{"plane":[{"task":"` + task + `","head_sha":"` + shadowCompareHead + `","observed":"success"}],` +
		`"actions":[{"job":"build","head_sha":"` + shadowCompareHead + `","conclusion":"success"}]}`
	var out bytes.Buffer
	if err := githubShadowCompare(strings.NewReader(input), &out); err != nil {
		t.Fatalf("comparison refused: %v", err)
	}
	if strings.Contains(out.String(), "judged by Actions") {
		t.Fatalf("clean page carries the judged line: %q", out.String())
	}
}

// shadowEvidenceCommitJudged builds one pull request's comparison in which this
// plane ran one task and Actions concluded a second job the plane never ran.
// The helper above always names the job "build", which cannot produce this
// shape.
func shadowEvidenceCommitJudged(task, head, observed, conclusion, otherJob, otherConclusion string) string {
	return `{"plane":[{"task":"` + task + `","head_sha":"` + head + `","observed":"` + observed + `"}],` +
		`"actions":[{"job":"build","head_sha":"` + head + `","conclusion":"` + conclusion + `"},` +
		`{"job":"` + otherJob + `","head_sha":"` + head + `","conclusion":"` + otherConclusion + `"}]}`
}

// The accumulation carries no evidence for a task no commit ran, so a failing
// Actions job for such a task is in no task's evidence and in none of
// ready/conflicting/insufficient. Both writers name it against its own commit,
// or it is recoverable from nothing.
func TestTheEvidenceNamesAJudgementNoCommitRanAgainst(t *testing.T) {
	exercised, skipped := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t,
		`{"`+exercised+`":"build","`+skipped+`":"lint"}`))
	input := shadowEvidenceInputDocument(1,
		shadowEvidenceCommitJudged(exercised, evidenceHeadOne, "success", "success", "lint", "failure"))

	var document bytes.Buffer
	if err := githubShadowEvidence(strings.NewReader(input), &document); err != nil {
		t.Fatalf("githubShadowEvidence: %v", err)
	}
	report := decodeShadowEvidence(t, document.String())
	// The judgement moves nothing: it is not evidence, and this command
	// does not fail over it. That is exactly why it has to be visible.
	if report["settled"] != true {
		t.Fatalf("settled %v, want true", report["settled"])
	}
	commits, _ := report["commits"].([]any)
	if len(commits) != 1 {
		t.Fatalf("commits %v, want one", report["commits"])
	}
	commit, _ := commits[0].(map[string]any)
	judged, _ := commit["judged"].([]any)
	if len(judged) != 1 || judged[0] != skipped+" (lint: failure)" {
		t.Fatalf("judged %v, want [%s (lint: failure)]", commit["judged"], skipped)
	}

	var page bytes.Buffer
	if err := githubEvidencePage(strings.NewReader(input), &page); err != nil {
		t.Fatalf("githubEvidencePage: %v", err)
	}
	want := "judged by Actions without a run on " + evidenceHeadOne + ": " + skipped + " (lint: failure)"
	if !strings.Contains(page.String(), want) {
		t.Fatalf("the judgement is not named on the page:\n%s", page.String())
	}
	// Both facts are said, against the same commit.
	if !strings.Contains(page.String(), "not exercised on "+evidenceHeadOne+": "+skipped) {
		t.Fatalf("the judged task is dropped from the unexercised line:\n%s", page.String())
	}
}

// A judgement is named against the commit it was made on. Accumulating them
// would say the other side failed lint somewhere without saying which pull
// request to open.
func TestAJudgementIsNamedAgainstItsOwnCommit(t *testing.T) {
	exercised, skipped := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t,
		`{"`+exercised+`":"build","`+skipped+`":"lint"}`))
	input := shadowEvidenceInputDocument(1,
		shadowEvidenceCommitJudged(exercised, evidenceHeadOne, "success", "success", "lint", "failure"),
		shadowEvidenceCommit(exercised, evidenceHeadTwo, "success", "success"))

	var page bytes.Buffer
	if err := githubEvidencePage(strings.NewReader(input), &page); err != nil {
		t.Fatalf("githubEvidencePage: %v", err)
	}
	if !strings.Contains(page.String(), "judged by Actions without a run on "+evidenceHeadOne) {
		t.Fatalf("the judged commit is not named:\n%s", page.String())
	}
	if strings.Contains(page.String(), "judged by Actions without a run on "+evidenceHeadTwo) {
		t.Fatalf("a commit nothing was judged on carries the line:\n%s", page.String())
	}
	// The commit that skipped the task without a judgement still says so.
	if !strings.Contains(page.String(), "not exercised on "+evidenceHeadTwo+": "+skipped) {
		t.Fatalf("the second commit's unexercised line is missing:\n%s", page.String())
	}
}

// An ordinary evidence set says nothing about judgements without a run, in
// either writer. A line on every clean page teaches a reader to skip it, and
// the document field stays present as an empty list rather than going null.
func TestAnOrdinaryEvidenceSetNamesNoJudgementWithoutARun(t *testing.T) {
	exercised, skipped := twoCatalogTasks(t)
	t.Setenv(github.EnvCheckRunMode, "shadow")
	t.Setenv(github.EnvShadowCorrespondenceFile, writeCorrespondence(t,
		`{"`+exercised+`":"build","`+skipped+`":"lint"}`))
	input := shadowEvidenceInputDocument(1,
		shadowEvidenceCommit(exercised, evidenceHeadOne, "success", "success"))

	var document bytes.Buffer
	if err := githubShadowEvidence(strings.NewReader(input), &document); err != nil {
		t.Fatalf("githubShadowEvidence: %v", err)
	}
	report := decodeShadowEvidence(t, document.String())
	commits, _ := report["commits"].([]any)
	commit, _ := commits[0].(map[string]any)
	judged, ok := commit["judged"].([]any)
	if !ok {
		t.Fatalf("judged %v is not a list", commit["judged"])
	}
	if len(judged) != 0 {
		t.Fatalf("judged %v, want empty", commit["judged"])
	}

	var page bytes.Buffer
	if err := githubEvidencePage(strings.NewReader(input), &page); err != nil {
		t.Fatalf("githubEvidencePage: %v", err)
	}
	if strings.Contains(page.String(), "judged by Actions") {
		t.Fatalf("a clean page carries the judged line:\n%s", page.String())
	}
}
