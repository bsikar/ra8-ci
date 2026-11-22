// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsikar/ra8ci/internal/testprivatefile"
)

func TestParseSignNeutralArgsRefusesInvalidInputs(t *testing.T) {
	bad := map[string][]string{
		"empty":          nil,
		"missing key-id": {"--profile", "/tmp/p.json", "--key-file", "/tmp/k"},
		"missing file":   {"--profile", "/tmp/p.json", "--key-id", "k1"},
		"trailing arg":   {"--profile", "/tmp/p.json", "--key-id", "k1", "--key-file", "/tmp/k", "extra"},
		"unsafe key-id":  {"--profile", "/tmp/p.json", "--key-id", "bad/id", "--key-file", "/tmp/k"},
		"unknown flag":   {"--bogus"},
	}
	for name, args := range bad {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := parseSignNeutralArgs(args); err == nil {
				t.Fatalf("parseSignNeutralArgs(%v) succeeded, want error", args)
			}
		})
	}
	profile, keyID, keyFile, err := parseSignNeutralArgs([]string{
		"--profile", "/etc/ra8ci/ek-ra8d2-neutral-profile.json",
		"--key-id", "board-agent-star-v1",
		"--key-file", "/etc/ra8ci/neutral-signing.key",
	})
	if err != nil || profile == "" || keyID != "board-agent-star-v1" || keyFile == "" {
		t.Fatalf("unexpected parse result (%q, %q, %q, %v)", profile, keyID, keyFile, err)
	}
}

func TestReadNeutralSigningSeedValidatesSizeAndEncoding(t *testing.T) {
	dir := t.TempDir()
	goodPath := filepath.Join(dir, "good.key")
	seed := make([]byte, 32)
	if err := os.WriteFile(goodPath, []byte(base64.StdEncoding.EncodeToString(seed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := testprivatefile.OwnerOnly(goodPath); err != nil {
		t.Fatal(err)
	}
	got, err := readNeutralSigningSeed(goodPath)
	if err != nil || len(got) != 32 {
		t.Fatalf("readNeutralSigningSeed(good) = len %d err %v", len(got), err)
	}

	shortPath := filepath.Join(dir, "short.key")
	if err := os.WriteFile(shortPath, []byte(base64.StdEncoding.EncodeToString([]byte("short"))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := testprivatefile.OwnerOnly(shortPath); err != nil {
		t.Fatal(err)
	}
	if _, err := readNeutralSigningSeed(shortPath); err == nil {
		t.Fatal("readNeutralSigningSeed accepted short seed")
	}

	if _, err := decodeNeutralChallenge(strings.NewReader("")); err == nil {
		t.Fatal("decodeNeutralChallenge accepted empty stdin")
	}
}

func TestBoardFreeAndFinishRecoveryRefuseBadBoardNames(t *testing.T) {
	for _, fn := range []func(context.Context, []string) error{boardFreeCommand, boardFinishRecoveryCommand} {
		for _, args := range [][]string{nil, {"ek ra8d2"}, {"../ek-ra8d2"}, {"ek-ra8d2", "extra"}} {
			if err := fn(context.Background(), args); err == nil || !strings.HasPrefix(err.Error(), "usage: ra8ci board ") {
				t.Fatalf("command(%v) = %v, want usage error", args, err)
			}
		}
	}
}

func TestResolveNeutralProducerRejectsHalfEnvConfig(t *testing.T) {
	env := map[string]string{envNeutralProfileFile: "/etc/ra8ci/p.json"}
	_, err := resolveNeutralProducer(func(k string) string { return env[k] })
	if err == nil || !strings.Contains(err.Error(), envNeutralKeyID) {
		t.Fatalf("resolveNeutralProducer half config = %v, want missing %s named", err, envNeutralKeyID)
	}
}
