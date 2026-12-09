// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/neutral"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/privatefile"
)

const (
	maxNeutralChallengeBytes = 16 << 10
	maxNeutralKeyFileBytes   = 1024
)

var neutralKeyIDRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func hilSignNeutralCommand(ctx context.Context, args []string) error {
	profilePath, keyID, keyFile, err := parseSignNeutralArgs(args)
	if err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil {
		return errors.New("neutral signing requires an active context")
	}
	observer, err := openNeutralObserver(profilePath)
	if err != nil {
		return fmt.Errorf("load neutral observer: %w", err)
	}
	seed, err := readNeutralSigningSeed(keyFile)
	if err != nil {
		return err
	}
	defer clear(seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	defer clear(privateKey)

	producer, err := neutral.NewProducer(keyID, privateKey, observer, nil)
	if err != nil {
		return fmt.Errorf("neutral receipt producer: %w", err)
	}
	challenge, err := decodeNeutralChallenge(os.Stdin)
	if err != nil {
		return err
	}
	receipt, err := producer.ProduceNeutralReceipt(ctx, challenge)
	if err != nil {
		return fmt.Errorf("produce neutral receipt: %w", err)
	}
	_, err = os.Stdout.Write(append(receipt, '\n'))
	return err
}

func parseSignNeutralArgs(args []string) (string, string, string, error) {
	const usage = "usage: ra8-ci hil sign-neutral --profile FILE --key-id ID --key-file FILE"
	flags := flag.NewFlagSet("hil sign-neutral", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	profilePath := flags.String("profile", "", "neutral fixture profile JSON path")
	keyID := flags.String("key-id", "", "signing key identifier")
	keyFile := flags.String("key-file", "", "owner-only base64 Ed25519 seed file")
	if err := flags.Parse(args); err != nil {
		return "", "", "", fmt.Errorf("%s: %w", usage, err)
	}
	if flags.NArg() != 0 || *profilePath == "" || *keyID == "" || *keyFile == "" {
		return "", "", "", errors.New(usage)
	}
	if !neutralKeyIDRE.MatchString(*keyID) {
		return "", "", "", errors.New("sign-neutral --key-id contains invalid characters")
	}
	return *profilePath, *keyID, *keyFile, nil
}

func readNeutralSigningSeed(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxNeutralKeyFileBytes {
		return nil, errors.New("neutral signing key file must be a bounded regular file")
	}
	if err := privatefile.Check(path); err != nil {
		return nil, fmt.Errorf("neutral signing key file is not private: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read neutral signing key file: %w", err)
	}
	defer clear(raw)
	trimmed := strings.TrimSpace(string(raw))
	seed, err := base64.StdEncoding.Strict().DecodeString(trimmed)
	if err != nil || len(seed) != ed25519.SeedSize {
		clear(seed)
		return nil, errors.New("neutral signing key must decode to a 32-byte Ed25519 seed")
	}
	return seed, nil
}

func decodeNeutralChallenge(r io.Reader) (store.NeutralChallenge, error) {
	if r == nil {
		return store.NeutralChallenge{}, errors.New("neutral challenge input reader is nil")
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxNeutralChallengeBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxNeutralChallengeBytes {
		return store.NeutralChallenge{}, errors.New("neutral challenge stdin must be non-empty JSON within 16 KiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var challenge store.NeutralChallenge
	if err := decoder.Decode(&challenge); err != nil {
		return store.NeutralChallenge{}, fmt.Errorf("decode neutral challenge: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return store.NeutralChallenge{}, errors.New("neutral challenge contains trailing data")
	}
	return challenge, nil
}
