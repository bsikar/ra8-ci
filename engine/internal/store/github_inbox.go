package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type GitHubMessage struct {
	Repository string          `json:"repository,omitempty"`
	ScaleSetID string          `json:"scale_set_id"`
	SessionID  string          `json:"session_id"`
	MessageID  string          `json:"message_id"`
	Payload    json.RawMessage `json:"payload"`
}

func validMessage(in GitHubMessage) bool {
	if len(in.Repository) > 512 || len(in.ScaleSetID) < 1 || len(in.ScaleSetID) > 128 || len(in.SessionID) < 1 || len(in.SessionID) > 256 || len(in.MessageID) < 1 || len(in.MessageID) > 256 {
		return false
	}
	_, ok := validObject(in.Payload)
	return ok
}

// SaveGitHubMessage is the durable-before-ACK barrier for scale-set messages.
// The same identity and payload may be replayed, but conflicting reuse fails.
func (s *Store) SaveGitHubMessage(ctx context.Context, scaleSetID, sessionID, messageID string, payload json.RawMessage) error {
	return s.saveGitHubMessage(ctx, "", scaleSetID, sessionID, messageID, payload)
}

// SaveGitHubMessageForRepository persists a scale-set message isolated by
// repository + scale_set_id so two repositories sharing a numeric scale_set_id
// cannot collide or read each other's inbox.
func (s *Store) SaveGitHubMessageForRepository(ctx context.Context, repository, scaleSetID, sessionID, messageID string, payload json.RawMessage) error {
	if repository == "" {
		return fmt.Errorf("%w: GitHub message repository", ErrInvalid)
	}
	return s.saveGitHubMessage(ctx, repository, scaleSetID, sessionID, messageID, payload)
}

func (s *Store) saveGitHubMessage(ctx context.Context, repository, scaleSetID, sessionID, messageID string, payload json.RawMessage) error {
	in := GitHubMessage{Repository: repository, ScaleSetID: scaleSetID, SessionID: sessionID, MessageID: messageID, Payload: payload}
	if s == nil || s.pool == nil || !validMessage(in) {
		return fmt.Errorf("%w: GitHub message", ErrInvalid)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin inbox insert: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var inserted string
	err = tx.QueryRow(ctx, `INSERT INTO github_scaleset_inbox
		(repository, scale_set_id, session_id, message_id, payload) VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT DO NOTHING RETURNING message_id`, repository, scaleSetID, sessionID, messageID, payload).Scan(&inserted)
	if errors.Is(err, pgx.ErrNoRows) {
		var same bool
		err = tx.QueryRow(ctx, `SELECT payload=$5::jsonb FROM github_scaleset_inbox
			WHERE repository=$1 AND scale_set_id=$2 AND session_id=$3 AND message_id=$4`,
			repository, scaleSetID, sessionID, messageID, payload).Scan(&same)
		if err != nil {
			return fmt.Errorf("%w: replay lookup: %v", ErrUnavailable, err)
		}
		if !same {
			return fmt.Errorf("%w: GitHub message ID reused with different payload", ErrConflict)
		}
	} else if err != nil {
		return fmt.Errorf("%w: inbox insert: %v", ErrUnavailable, err)
	} else {
		subjectID := scaleSetID + "/" + sessionID + "/" + messageID
		if repository != "" {
			subjectID = repository + "/" + subjectID
		}
		if err := appendAudit(ctx, tx, "github-scaleset", "github.message.received", "github_message", subjectID, "ok", "", "pending", "", nil); err != nil {
			return fmt.Errorf("%w: inbox audit: %v", ErrUnavailable, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit inbox: %v", ErrUnavailable, err)
	}
	return nil
}

func (s *Store) MarkGitHubMessageProcessed(ctx context.Context, scaleSetID, sessionID, messageID string) error {
	return s.markGitHubMessageProcessed(ctx, "", scaleSetID, sessionID, messageID)
}

func (s *Store) MarkGitHubMessageProcessedForRepository(ctx context.Context, repository, scaleSetID, sessionID, messageID string) error {
	if repository == "" {
		return fmt.Errorf("%w: GitHub message repository", ErrInvalid)
	}
	return s.markGitHubMessageProcessed(ctx, repository, scaleSetID, sessionID, messageID)
}

func (s *Store) markGitHubMessageProcessed(ctx context.Context, repository, scaleSetID, sessionID, messageID string) error {
	if s == nil || s.pool == nil || !validMessage(GitHubMessage{Repository: repository, ScaleSetID: scaleSetID, SessionID: sessionID, MessageID: messageID, Payload: json.RawMessage(`{}`)}) {
		return fmt.Errorf("%w: GitHub message identity", ErrInvalid)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin inbox update: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var wasPending bool
	err = tx.QueryRow(ctx, `SELECT processed_at IS NULL FROM github_scaleset_inbox
		WHERE repository=$1 AND scale_set_id=$2 AND session_id=$3 AND message_id=$4 FOR UPDATE`,
		repository, scaleSetID, sessionID, messageID).Scan(&wasPending)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: find inbox message: %v", ErrUnavailable, err)
	}
	if wasPending {
		_, err = tx.Exec(ctx, `UPDATE github_scaleset_inbox SET processed_at=clock_timestamp()
			WHERE repository=$1 AND scale_set_id=$2 AND session_id=$3 AND message_id=$4 AND processed_at IS NULL`,
			repository, scaleSetID, sessionID, messageID)
		if err != nil {
			return fmt.Errorf("%w: mark inbox processed: %v", ErrUnavailable, err)
		}
		subjectID := scaleSetID + "/" + sessionID + "/" + messageID
		if repository != "" {
			subjectID = repository + "/" + subjectID
		}
		if err := appendAudit(ctx, tx, "github-scaleset", "github.message.processed", "github_message", subjectID, "ok", "pending", "processed", "", nil); err != nil {
			return fmt.Errorf("%w: inbox processed audit: %v", ErrUnavailable, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit inbox update: %v", ErrUnavailable, err)
	}
	return nil
}

func (s *Store) ListPendingGitHubMessages(ctx context.Context, limit int) ([]GitHubMessage, error) {
	if s == nil || s.pool == nil || limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("%w: inbox page size", ErrInvalid)
	}
	rows, err := s.pool.Query(ctx, `SELECT repository, scale_set_id, session_id, message_id, payload
		FROM github_scaleset_inbox WHERE processed_at IS NULL ORDER BY received_at LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: inbox query: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	return scanGitHubMessages(rows)
}

// ListPendingGitHubMessagesForScaleSet prevents another scale set's backlog
// from starving replay for the requested controller session.
func (s *Store) ListPendingGitHubMessagesForScaleSet(ctx context.Context, scaleSetID string, limit int) ([]GitHubMessage, error) {
	return s.listPendingGitHubMessagesForScaleSet(ctx, "", scaleSetID, limit)
}

// ListPendingGitHubMessagesForRepoScaleSet scopes inbox replay by repository +
// scale_set_id.
func (s *Store) ListPendingGitHubMessagesForRepoScaleSet(ctx context.Context, repository, scaleSetID string, limit int) ([]GitHubMessage, error) {
	if repository == "" {
		return nil, fmt.Errorf("%w: scale-set inbox repository", ErrInvalid)
	}
	return s.listPendingGitHubMessagesForScaleSet(ctx, repository, scaleSetID, limit)
}

func (s *Store) listPendingGitHubMessagesForScaleSet(ctx context.Context, repository, scaleSetID string, limit int) ([]GitHubMessage, error) {
	if s == nil || s.pool == nil || len(repository) > 512 || len(scaleSetID) < 1 || len(scaleSetID) > 128 || limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("%w: scale-set inbox page", ErrInvalid)
	}
	rows, err := s.pool.Query(ctx, `SELECT repository, scale_set_id, session_id, message_id, payload
		FROM github_scaleset_inbox WHERE repository=$1 AND scale_set_id=$2 AND processed_at IS NULL
		ORDER BY received_at, session_id, message_id LIMIT $3`, repository, scaleSetID, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: scale-set inbox query: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	return scanGitHubMessages(rows)
}

func scanGitHubMessages(rows pgx.Rows) ([]GitHubMessage, error) {
	messages := make([]GitHubMessage, 0)
	for rows.Next() {
		var msg GitHubMessage
		if err := rows.Scan(&msg.Repository, &msg.ScaleSetID, &msg.SessionID, &msg.MessageID, &msg.Payload); err != nil {
			return nil, fmt.Errorf("%w: inbox scan: %v", ErrUnavailable, err)
		}
		messages = append(messages, msg)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: inbox rows: %v", ErrUnavailable, err)
	}
	return messages, nil
}
