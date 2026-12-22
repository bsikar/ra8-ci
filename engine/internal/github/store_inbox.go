package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// InboxStore is the narrow PostgreSQL persistence contract used by the
// scale-set controller. It allows unit tests without a database.
type InboxStore interface {
	SaveGitHubMessage(context.Context, string, string, string, json.RawMessage) error
	MarkGitHubMessageProcessed(context.Context, string, string, string) error
	ListPendingGitHubMessagesForScaleSet(context.Context, string, int) ([]store.GitHubMessage, error)
}

// RepoInboxStore optionally scopes scale-set replay inbox entries by
// owner/repository so repositories with colliding scale_set_id values stay isolated.
type RepoInboxStore interface {
	InboxStore
	SaveGitHubMessageForRepository(context.Context, string, string, string, string, json.RawMessage) error
	MarkGitHubMessageProcessedForRepository(context.Context, string, string, string, string) error
	ListPendingGitHubMessagesForRepoScaleSet(context.Context, string, string, int) ([]store.GitHubMessage, error)
}

// completedInboxStore optionally checks which job IDs already have durable
// Completed events persisted in the inbox for a scale set.
type completedInboxStore interface {
	ListCompletedGitHubJobIDsForScaleSet(context.Context, string, []string) (map[string]struct{}, error)
}

// repoCompletedInboxStore scopes durable Completed job-ID lookup by repository
// and scale_set_id.
type repoCompletedInboxStore interface {
	ListCompletedGitHubJobIDsForRepoScaleSet(context.Context, string, string, []string) (map[string]struct{}, error)
}

var _ completedInboxStore = (*store.Store)(nil)
var _ repoCompletedInboxStore = (*store.Store)(nil)

// StoreInbox adapts the transactional store to the listener's replay contract.
type StoreInbox struct {
	backend    InboxStore
	repoStore  RepoInboxStore
	repository string
	scaleSetID int
}

func newStoreInbox(backend InboxStore, scaleSetID int) (*StoreInbox, error) {
	if backend == nil || scaleSetID <= 0 {
		return nil, errors.New("github inbox requires store and positive scale-set ID")
	}
	return &StoreInbox{backend: backend, scaleSetID: scaleSetID}, nil
}

func NewStoreInboxForRepository(backend RepoInboxStore, repository string, scaleSetID int) (*StoreInbox, error) {
	if backend == nil || strings.TrimSpace(repository) == "" || scaleSetID <= 0 {
		return nil, errors.New("github repo inbox requires store, repository, and positive scale-set ID")
	}
	return &StoreInbox{
		backend:    backend,
		repoStore:  backend,
		repository: strings.TrimSpace(repository),
		scaleSetID: scaleSetID,
	}, nil
}

func (i *StoreInbox) Save(ctx context.Context, message Message) error {
	if i == nil || message.ScaleSetID != i.scaleSetID || message.SessionID == "" || message.MessageID <= 0 {
		return errors.New("github inbox identity mismatch")
	}
	payload, err := json.Marshal(message)
	if err != nil {
		return err
	}
	if i.repoStore != nil && i.repository != "" {
		return i.repoStore.SaveGitHubMessageForRepository(ctx, i.repository, strconv.Itoa(message.ScaleSetID), message.SessionID, strconv.Itoa(message.MessageID), payload)
	}
	return i.backend.SaveGitHubMessage(ctx, strconv.Itoa(message.ScaleSetID), message.SessionID, strconv.Itoa(message.MessageID), payload)
}

func (i *StoreInbox) Pending(ctx context.Context, limit int) ([]Message, error) {
	if i == nil || limit < 1 || limit > 1000 {
		return nil, errors.New("invalid github inbox page")
	}
	var (
		rows []store.GitHubMessage
		err  error
	)
	if i.repoStore != nil && i.repository != "" {
		rows, err = i.repoStore.ListPendingGitHubMessagesForRepoScaleSet(ctx, i.repository, strconv.Itoa(i.scaleSetID), limit)
	} else {
		rows, err = i.backend.ListPendingGitHubMessagesForScaleSet(ctx, strconv.Itoa(i.scaleSetID), limit)
	}
	if err != nil {
		return nil, err
	}
	result := make([]Message, 0, len(rows))
	for _, row := range rows {
		var message Message
		if err := json.Unmarshal(row.Payload, &message); err != nil {
			return nil, fmt.Errorf("decode github message: %w", err)
		}
		if row.ScaleSetID != strconv.Itoa(i.scaleSetID) || row.SessionID != message.SessionID || row.MessageID != strconv.Itoa(message.MessageID) || message.ScaleSetID != i.scaleSetID {
			return nil, errors.New("github inbox payload identity mismatch")
		}
		result = append(result, message)
	}
	return result, nil
}

func (i *StoreInbox) MarkProcessed(ctx context.Context, message Message) error {
	if i == nil || message.ScaleSetID != i.scaleSetID || message.SessionID == "" || message.MessageID <= 0 {
		return errors.New("github inbox identity mismatch")
	}
	if i.repoStore != nil && i.repository != "" {
		return i.repoStore.MarkGitHubMessageProcessedForRepository(ctx, i.repository, strconv.Itoa(i.scaleSetID), message.SessionID, strconv.Itoa(message.MessageID))
	}
	return i.backend.MarkGitHubMessageProcessed(ctx, strconv.Itoa(i.scaleSetID), message.SessionID, strconv.Itoa(message.MessageID))
}

// CompletedJobIDs returns the subset of jobIDs that already have durable
// Completed events in this scale set's inbox, allowing replay to prune
// completed jobs from pending deferred messages after a restart.
func (i *StoreInbox) CompletedJobIDs(ctx context.Context, jobIDs []string) (map[string]struct{}, error) {
	if i == nil || i.scaleSetID <= 0 {
		return nil, errors.New("github inbox requires positive scale-set ID")
	}
	if len(jobIDs) == 0 {
		return map[string]struct{}{}, nil
	}
	if i.repoStore != nil && i.repository != "" {
		if lookup, ok := i.repoStore.(repoCompletedInboxStore); ok {
			return lookup.ListCompletedGitHubJobIDsForRepoScaleSet(ctx, i.repository, strconv.Itoa(i.scaleSetID), jobIDs)
		}
	}
	if lookup, ok := i.backend.(completedInboxStore); ok {
		return lookup.ListCompletedGitHubJobIDsForScaleSet(ctx, strconv.Itoa(i.scaleSetID), jobIDs)
	}
	return map[string]struct{}{}, nil
}
