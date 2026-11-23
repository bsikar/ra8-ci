// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/bsikar/ra8ci/internal/privatefile"
	"github.com/bsikar/ra8ci/internal/store"
	"github.com/bsikar/ra8ci/internal/testprivatefile"
)

func TestSSHAccessStorePersistsOnePrivateKeyPerReservation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "keys")
	keys, err := NewSSHAccessStore(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := testprivatefile.OwnerOnly(root); err != nil {
		t.Fatalf("make %s owner-only: %v", root, err)
	}
	reservationID, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	const callers = 16
	results := make(chan SSHAccessKey, callers)
	errorsFound := make(chan error, callers)
	var workers sync.WaitGroup
	for range callers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			key, err := keys.Ensure(reservationID)
			if err != nil {
				errorsFound <- err
				return
			}
			results <- key
		}()
	}
	workers.Wait()
	close(results)
	close(errorsFound)
	for err := range errorsFound {
		t.Fatal(err)
	}
	var first SSHAccessKey
	for key := range results {
		if first.PublicKey == "" {
			first = key
			continue
		}
		if key.PublicKey != first.PublicKey || key.PrivateKeyFile != first.PrivateKeyFile {
			t.Fatal("concurrent Ensure returned different reservation keys")
		}
	}
	if first.PublicKey == "" || !strings.HasPrefix(first.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("invalid OpenSSH public key: %q", first.PublicKey)
	}
	fields := strings.Fields(first.PublicKey)
	if len(fields) != 3 {
		t.Fatalf("public key has unexpected fields: %q", first.PublicKey)
	}
	wire, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(wire) < 4 {
		t.Fatal("public key wire encoding is invalid")
	}
	typeLength := int(binary.BigEndian.Uint32(wire[:4]))
	if typeLength != len("ssh-ed25519") || string(wire[4:4+typeLength]) != "ssh-ed25519" {
		t.Fatal("public key algorithm does not match its OpenSSH label")
	}
	info, err := os.Stat(first.PrivateKeyFile)
	loaded, err := keys.Load(reservationID)
	if err != nil || loaded.PublicKey != first.PublicKey {
		t.Fatalf("Load changed or failed the reservation key: %+v, %v", loaded, err)
	}
	if err != nil || privatefile.Check(first.PrivateKeyFile) != nil {
		t.Fatalf("private key is not owner-only: %v, %v", info, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode is not 0600: %v", info.Mode().Perm())
	}
	again, err := keys.Ensure(reservationID)
	if err != nil || again.PublicKey != first.PublicKey {
		if _, err := keys.Load(reservationID); err == nil {
			t.Fatal("Load created or returned a removed key")
		}
		t.Fatalf("key did not survive reopening: %+v, %v", again, err)
	}
	if err := keys.Remove(reservationID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(first.PrivateKeyFile); !os.IsNotExist(err) {
		t.Fatalf("private key remains after removal: %v", err)
	}
	recreated, err := keys.Ensure(reservationID)
	if err != nil || recreated.PublicKey == first.PublicKey {
		t.Fatalf("removed key was not replaced: %+v, %v", recreated, err)
	}
}

func TestReservationIdentityIsReadableByOpenSSH(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is unavailable")
	}
	keys, err := NewSSHAccessStore(filepath.Join(t.TempDir(), "keys"))
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := store.NewID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.Ensure(reservation)
	if err != nil {
		t.Fatal(err)
	}
	identity := filepath.Join(t.TempDir(), "guest-identity")
	if err := keys.WriteOpenSSHIdentity(reservation, identity); err != nil {
		t.Fatal(err)
	}
	got, err := exec.Command(keygen, "-y", "-f", identity).Output()
	if err != nil {
		t.Fatalf("OpenSSH could not read the reservation identity: %v", err)
	}
	if strings.TrimSpace(string(got)) != key.PublicKey {
		t.Fatal("OpenSSH identity did not preserve the reservation public key")
	}
}
