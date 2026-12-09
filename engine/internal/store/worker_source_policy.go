package store

import (
	"fmt"
	"regexp"
	"slices"

	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

var workerRepositoryPattern = regexp.MustCompile("^([A-Za-z0-9][A-Za-z0-9-]{0,98})/[A-Za-z0-9_.-]{1,100}$")

// WorkerSourcePolicy approves exact revisions for worker claims. Explicit
// repository pins, including an empty map, replace the legacy global pin.
type WorkerSourcePolicy struct {
	legacyCommit string
	commits      map[string][]string
}

func NewWorkerSourcePolicy(legacyCommit string, commits map[string][]string) (WorkerSourcePolicy, error) {
	if commits == nil {
		if legacyCommit != "" && !protocol.ValidCommit(legacyCommit) {
			return WorkerSourcePolicy{}, fmt.Errorf("%w: invalid legacy worker commit", ErrInvalid)
		}
		return WorkerSourcePolicy{legacyCommit: legacyCommit}, nil
	}
	pins := make(map[string][]string, len(commits))
	for repository, revisions := range commits {
		if !workerRepositoryPattern.MatchString(repository) || len(revisions) == 0 {
			return WorkerSourcePolicy{}, fmt.Errorf("%w: worker source entry requires an owner/repository and approved commits", ErrInvalid)
		}
		seen := make(map[string]bool, len(revisions))
		for _, commit := range revisions {
			if !protocol.ValidCommit(commit) || seen[commit] {
				return WorkerSourcePolicy{}, fmt.Errorf("%w: worker source entry contains an invalid or duplicate commit", ErrInvalid)
			}
			seen[commit] = true
		}
		pins[repository] = slices.Clone(revisions)
	}
	return WorkerSourcePolicy{commits: pins}, nil
}

func (p WorkerSourcePolicy) Enabled() bool {
	return p.legacyCommit != "" || len(p.commits) != 0
}

func (p WorkerSourcePolicy) allows(repository, commit string) bool {
	return (p.legacyCommit != "" && p.legacyCommit == commit) || slices.Contains(p.commits[repository], commit)
}
