// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package boardagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"benchci/internal/store"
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
	target, err := checkoutPath(checkoutRoot, assignment.ArtifactPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fmt.Errorf("create pinned artifact directory: %v", err)
	}
	if err := os.WriteFile(target, data, 0o644); err != nil {
		return fmt.Errorf("write pinned artifact: %v", err)
	}
	return nil
}

// checkoutPath resolves one checkout-relative path under the checkout root
// and refuses anything that would land outside it.
func checkoutPath(root, relative string) (string, error) {
	base, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve checkout root: %v", err)
	}
	target, err := filepath.Abs(filepath.Join(root, filepath.FromSlash(relative)))
	if err != nil {
		return "", fmt.Errorf("resolve pinned artifact path: %v", err)
	}
	if target == base || !strings.HasPrefix(target, base+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: pinned artifact escapes the checkout", ErrInvalidAgent)
	}
	return target, nil
}
