package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestPublishCheckRunRequest(t *testing.T) {
	const id = "018d0197-8e4c-7a25-8e3f-d272ca09f1a2"
	request := "{\"run_id\":\"" + id + "\"}"
	for _, tc := range []struct {
		name, input string
		valid       bool
	}{
		{"stored run", request, true},
		{"legacy outcomes", "{\"head_sha\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"runs\":[{\"task\":\"check\",\"state\":\"failed\"}]}", true},
		{"mixed", "{\"run_id\":\"" + id + "\",\"runs\":[]}", false},
		{"bad ID", "{\"run_id\":\"../../invalid\"}", false},
		{"second document", request + "{}", false},
		{"oversize", request + strings.Repeat(" ", maxCheckRunPublishBytes), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input, err := readCheckRunPublishRequest(strings.NewReader(tc.input))
			if (err == nil) != tc.valid {
				t.Fatalf("read request error = %v, want success = %t", err, tc.valid)
			}
			if tc.input == request && input.RunID != id {
				t.Fatalf("decoded run ID = %q", input.RunID)
			}
			if tc.name == "legacy outcomes" && (len(input.Runs) != 1 || input.Runs[0].State != "failed") {
				t.Fatal("legacy outcomes changed")
			}
		})
	}
}

func TestPlanCheckRunsFromCompletedRun(t *testing.T) {
	const repo = "example/firmware"
	commit, digest := strings.Repeat("a", 40), strings.Repeat("b", 64)
	correspondence, err := github.NewShadowCorrespondence(map[string]string{
		"firmware-eil": "emulator test",
	}, []string{"firmware-eil"})
	if err != nil {
		t.Fatal(err)
	}
	ended := time.Now()
	run := store.Run{ID: "018d0197-8e4c-7a25-8e3f-d272ca09f1a2", Repository: repo, CommitSHA: commit,
		CatalogSHA256: digest, State: "terminal", EndedAt: &ended,
		Tasks: []store.Task{{Name: "firmware-eil", State: "failed"}, {Name: "uncovered", State: "succeeded"}},
	}
	document, err := checkRunOutcomesFromRun(run, repo, digest, correspondence)
	if err != nil {
		t.Fatal(err)
	}
	planned, err := planCheckRuns(github.ModeAuthoritative, correspondence, document)
	if err != nil {
		t.Fatal(err)
	}
	if len(planned) != 1 || planned[0].Run.HeadSHA != commit ||
		planned[0].Run.Name != "ra8ci / firmware-eil" || planned[0].Run.Conclusion != "failure" ||
		!strings.Contains(planned[0].Summary, run.ID) {
		t.Fatalf("unexpected planned checks: %+v", planned)
	}
	if _, err := checkRunOutcomesFromRun(run, "example/emulator", digest, correspondence); err == nil {
		t.Fatal("published a run from another repository")
	}
	if _, err := checkRunOutcomesFromRun(run, repo, strings.Repeat("c", 64), correspondence); err == nil {
		t.Fatal("published a run from another catalog")
	}
	run.State, run.EndedAt = "running", nil
	if _, err := checkRunOutcomesFromRun(run, repo, digest, correspondence); err == nil {
		t.Fatal("published an unfinished run")
	}
}
