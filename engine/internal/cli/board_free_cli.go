// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/bsikar/ra8-ci/engine/internal/boardclient"
	"github.com/bsikar/ra8-ci/engine/internal/envnames"
	"github.com/bsikar/ra8-ci/engine/internal/neutral"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

const (
	envNeutralProfileFile  = "RA8_CI_NEUTRAL_PROFILE_FILE"
	envNeutralKeyID        = "RA8_CI_NEUTRAL_KEY_ID"
	envNeutralKeyFile      = "RA8_CI_NEUTRAL_KEY_FILE"
	custodianNeutralHelper = "/usr/local/libexec/ra8-custodian-sign-neutral"
)

type custodianHelperProducer struct {
	helperPath string
}

func (p custodianHelperProducer) ProduceNeutralReceipt(ctx context.Context, challenge store.NeutralChallenge) ([]byte, error) {
	if ctx == nil || p.helperPath == "" {
		return nil, boardclient.ErrNeutralUnavailable
	}
	encoded, err := json.Marshal(challenge)
	if err != nil {
		return nil, fmt.Errorf("encode neutral challenge: %w", err)
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "sudo", "-n", p.helperPath)
	cmd.Stdin = bytes.NewReader(encoded)
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: neutral.MaxReceiptBytes}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 4096}
	if err := cmd.Run(); err != nil {
		detail := bytes.TrimSpace(stderr.Bytes())
		if len(detail) > 0 {
			return nil, fmt.Errorf("neutral signing helper failed: %s: %w", string(detail), err)
		}
		return nil, fmt.Errorf("neutral signing helper failed: %w", err)
	}
	receipt := bytes.TrimSpace(stdout.Bytes())
	if len(receipt) == 0 || len(receipt) > neutral.MaxReceiptBytes {
		return nil, boardclient.ErrInvalidNeutralProof
	}
	return receipt, nil
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		return 0, errors.New("subprocess output exceeded ceiling")
	}
	return w.buf.Write(p)
}

func resolveNeutralProducer(lookup func(string) string) (boardclient.NeutralReceiptProducer, error) {
	names := []string{envNeutralProfileFile, envNeutralKeyID, envNeutralKeyFile}
	anySet := false
	for _, name := range names {
		if environmentValue(lookup, name) != "" {
			anySet = true
			break
		}
	}
	if anySet {
		if missing := missingEnvironment(lookup, names...); len(missing) > 0 {
			return nil, environmentError("neutral observation", missing)
		}
		observer, err := openNeutralObserver(environmentValue(lookup, envNeutralProfileFile))
		if err != nil {
			return nil, fmt.Errorf("load neutral observer: %w", err)
		}
		keyID := environmentValue(lookup, envNeutralKeyID)
		if !neutralKeyIDRE.MatchString(keyID) {
			return nil, errors.New("RA8_CI_NEUTRAL_KEY_ID contains invalid characters")
		}
		seed, err := readNeutralSigningSeed(environmentValue(lookup, envNeutralKeyFile))
		if err != nil {
			return nil, err
		}
		defer clear(seed)
		priv := ed25519.NewKeyFromSeed(seed)
		defer clear(priv)
		return neutral.NewProducer(keyID, priv, observer, nil)
	}
	if ok, err := custodianNeutralHelperAvailable(custodianNeutralHelper); err != nil {
		return nil, err
	} else if ok {
		return custodianHelperProducer{helperPath: custodianNeutralHelper}, nil
	}
	return nil, boardclient.ErrNeutralUnavailable
}

func boardFreeCommand(ctx context.Context, args []string) error {
	if len(args) != 1 || !validBoardIDArgument(args[0]) {
		return errors.New("usage: ra8-ci board free <board-id>")
	}
	directory, err := currentBoardLeaseDirectory()
	if err != nil {
		return err
	}
	token, err := readBoardLeaseToken(directory, args[0])
	if err != nil {
		return err
	}
	producer, err := resolveNeutralProducer(envnames.GetVariable)
	if err != nil {
		return err
	}
	client, err := newBoardClient()
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	snapshot, err := client.Free(ctx, token, producer)
	if err != nil {
		return fmt.Errorf("free board %s: %w", args[0], err)
	}
	if snapshot.Phase == board.Ready || snapshot.Lease == nil || snapshot.Lease.ID != token.LeaseID {
		_ = os.Remove(filepath.Join(directory, token.BoardID+".json"))
	}
	return json.NewEncoder(os.Stdout).Encode(snapshot)
}

func boardFinishRecoveryCommand(ctx context.Context, args []string) error {
	if len(args) != 1 || !validBoardIDArgument(args[0]) {
		return errors.New("usage: ra8-ci board finish-recovery <board-id>")
	}
	producer, err := resolveNeutralProducer(envnames.GetVariable)
	if err != nil {
		return err
	}
	client, err := newBoardClient()
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	snapshot, err := client.FinishRecovery(ctx, args[0], producer)
	if err != nil {
		return fmt.Errorf("finish board recovery %s: %w", args[0], err)
	}
	return json.NewEncoder(os.Stdout).Encode(snapshot)
}
