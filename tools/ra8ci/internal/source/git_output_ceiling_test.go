// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package source

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func TestBoundedBufferAtMaxGitOutputAndOnePast(t *testing.T) {
	var exact boundedBuffer
	if n, err := exact.Write(bytes.Repeat([]byte("g"), maxGitOutput)); err != nil || n != maxGitOutput || exact.Len() != maxGitOutput {
		t.Fatalf("write of %d bytes: n=%d len=%d err=%v", maxGitOutput, n, exact.Len(), err)
	}

	want := fmt.Sprintf("%s: Git output exceeds %d bytes", ErrGit, maxGitOutput)
	n, err := exact.Write([]byte("x"))
	if n != 0 || !errors.Is(err, ErrGit) || err.Error() != want {
		t.Fatalf("1-byte write past %d got n=%d err=%v, want %q", maxGitOutput, n, err, want)
	}

	var singleOver boundedBuffer
	n, err = singleOver.Write(make([]byte, maxGitOutput+1))
	if n != 0 || !errors.Is(err, ErrGit) || err.Error() != want {
		t.Fatalf("single write of %d bytes got n=%d err=%v, want %q", maxGitOutput+1, n, err, want)
	}
}
