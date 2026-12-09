// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardagent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// HILArtifactClient fetches the bytes of the artifact the server pinned to
// a claimed HIL attempt.
type HILArtifactClient interface {
	FetchPinnedArtifact(context.Context, string, string, string) ([]byte, error)
}

// fetchAndPinArtifact fetches the bytes of the artifact the server pinned to
// this attempt, verifies their length and digest against the pin, and writes
// them to the declared path inside the checkout, so the flash step reads
// exactly the verified bytes and nothing else. It runs before the first step
// starts: a digest that does not hold refuses the attempt before the
// hardware moves.
func (a *Agent) fetchAndPinArtifact(ctx context.Context, checkoutRoot string,
	assignment store.BoardHILAssignment) error {
	if assignment.ArtifactPath == "" || assignment.ArtifactSHA256 == "" ||
		assignment.ArtifactTotalBytes <= 0 || assignment.ArtifactAttemptID == "" {
		return fmt.Errorf("%w: server did not pin a HIL artifact", ErrInvalidAgent)
	}
	if assignment.Task.HIL == nil || assignment.Task.HIL.Artifact.Path != assignment.ArtifactPath {
		return fmt.Errorf("%w: assignment and catalog disagree on the pinned artifact", ErrInvalidAgent)
	}
	if !protocol.ValidArtifactPath(assignment.ArtifactPath) {
		return fmt.Errorf("%w: pinned artifact escapes the checkout or has an invalid path", ErrInvalidAgent)
	}
	client, ok := a.client.(HILArtifactClient)
	if !ok {
		return fmt.Errorf("%w: HIL artifact client is unavailable", ErrInvalidAgent)
	}
	data, err := client.FetchPinnedArtifact(ctx, a.boardID, assignment.Attempt.ID, assignment.ArtifactPath)
	if err != nil {
		return fmt.Errorf("fetch pinned artifact: %v", err)
	}
	if int64(len(data)) != assignment.ArtifactTotalBytes {
		return fmt.Errorf("pinned artifact %s: fetched %d bytes, %d pinned",
			assignment.ArtifactPath, len(data), assignment.ArtifactTotalBytes)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != assignment.ArtifactSHA256 {
		return fmt.Errorf("pinned artifact %s: digest does not match the pin", assignment.ArtifactPath)
	}
	return stagePinnedArtifact(checkoutRoot, filepath.FromSlash(assignment.ArtifactPath), data)
}

// stagePinnedArtifact confines all writes to the checkout. Installing the
// verified bytes by rename also replaces an existing destination entry
// without opening or modifying the file it may refer to.
func stagePinnedArtifact(checkoutRoot, target string, data []byte) error {
	root, err := os.OpenRoot(checkoutRoot)
	if err != nil {
		return fmt.Errorf("open pinned-artifact checkout: %w", err)
	}
	defer root.Close()
	if err := root.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fmt.Errorf("create pinned artifact directory: %w", err)
	}
	temporary := filepath.Join(filepath.Dir(target), ".ra8-ci-artifact-"+rand.Text())
	file, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("create temporary pinned artifact: %w", err)
	}
	defer root.Remove(temporary)
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return fmt.Errorf("write pinned artifact: %w", err)
	}
	if err := root.Rename(temporary, target); err != nil {
		return fmt.Errorf("install pinned artifact: %w", err)
	}
	return nil
}
