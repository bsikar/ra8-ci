package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type checkRunPublishRequest struct {
	checkRunPublishInput
	RunID string `json:"run_id"`
}

func readCheckRunPublishRequest(in io.Reader) (checkRunPublishRequest, error) {
	var input checkRunPublishRequest
	raw, err := io.ReadAll(io.LimitReader(in, maxCheckRunPublishBytes+1))
	if err != nil {
		return input, fmt.Errorf("read task outcomes: %w", err)
	}
	if len(raw) > maxCheckRunPublishBytes {
		return input, fmt.Errorf("read task outcomes: larger than %d bytes", maxCheckRunPublishBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return input, fmt.Errorf("read task outcomes: %w", err)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return input, errors.New("read task outcomes: trailing content after the document")
	}
	if input.RunID != "" && (!store.ValidID(input.RunID) || input.HeadSHA != "" || input.Runs != nil) {
		return input, errors.New("publish-check-run requires either a valid run_id or explicit task outcomes")
	}
	return input, nil
}

// checkRunOutcomesFromRun projects only covered tasks from the terminal run.
func checkRunOutcomesFromRun(run store.Run, repository, catalogDigest string, correspondence *github.ShadowCorrespondence) (checkRunPublishInput, error) {
	if run.Repository != repository {
		return checkRunPublishInput{}, errors.New("run repository does not match the configured GitHub publisher")
	}
	if run.CatalogSHA256 != catalogDigest {
		return checkRunPublishInput{}, errors.New("run catalog does not match the configured catalog pin")
	}
	if !store.TerminalRunState(run.State) || run.EndedAt == nil {
		return checkRunPublishInput{}, errors.New("run has not ended")
	}
	document := checkRunPublishInput{HeadSHA: run.CommitSHA}
	for _, task := range run.Tasks {
		if _, covered := correspondence.Job(task.Name); covered {
			document.Runs = append(document.Runs, checkRunOutcome{
				Task: task.Name, State: task.State, Summary: fmt.Sprintf("ra8-ci run %s recorded %s for %s.", run.ID, task.State, task.Name),
			})
		}
	}
	return document, nil
}
