// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"fmt"
)

const listCompletedGitHubJobIDsSQL = `SELECT DISTINCT elem->>'JobID'
	FROM github_scaleset_inbox,
		LATERAL jsonb_array_elements(
			CASE WHEN jsonb_typeof(payload->'Completed')='array'
				THEN payload->'Completed'
				ELSE '[]'::jsonb
			END
		) AS elem
	WHERE repository=$1
		AND scale_set_id=$2
		AND jsonb_typeof(payload->'Completed')='array'
		AND elem->>'JobID' = ANY($3::text[])`

// ListCompletedGitHubJobIDsForScaleSet returns the subset of jobIDs that
// already appear in a durable Completed array in github_scaleset_inbox for the
// given scale set.
func (s *Store) ListCompletedGitHubJobIDsForScaleSet(ctx context.Context, scaleSetID string, jobIDs []string) (map[string]struct{}, error) {
	return s.listCompletedGitHubJobIDs(ctx, "", scaleSetID, jobIDs)
}

// ListCompletedGitHubJobIDsForRepoScaleSet scopes durable Completed job-ID
// lookup by repository and scale_set_id.
func (s *Store) ListCompletedGitHubJobIDsForRepoScaleSet(ctx context.Context, repository, scaleSetID string, jobIDs []string) (map[string]struct{}, error) {
	if repository == "" {
		return nil, fmt.Errorf("%w: scale-set inbox repository", ErrInvalid)
	}
	return s.listCompletedGitHubJobIDs(ctx, repository, scaleSetID, jobIDs)
}

func (s *Store) listCompletedGitHubJobIDs(ctx context.Context, repository, scaleSetID string, jobIDs []string) (map[string]struct{}, error) {
	if s == nil || s.pool == nil || ctx == nil || len(repository) > 512 || len(scaleSetID) < 1 || len(scaleSetID) > 128 {
		return nil, fmt.Errorf("%w: scale-set completed job lookup", ErrInvalid)
	}
	filtered := make([]string, 0, len(jobIDs))
	seen := make(map[string]struct{}, len(jobIDs))
	for _, id := range jobIDs {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		filtered = append(filtered, id)
	}
	if len(filtered) == 0 {
		return map[string]struct{}{}, nil
	}
	rows, err := s.pool.Query(ctx, listCompletedGitHubJobIDsSQL, repository, scaleSetID, filtered)
	if err != nil {
		return nil, fmt.Errorf("%w: scale-set completed job query: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	completed := make(map[string]struct{}, len(filtered))
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("%w: scan completed job ID: %v", ErrUnavailable, err)
		}
		if id != "" {
			completed[id] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate completed job IDs: %v", ErrUnavailable, err)
	}
	return completed, nil
}
