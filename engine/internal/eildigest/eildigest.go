// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package eildigest is the ra8ci:eil-digest gate: it pins the ELFs a task
// actually ran by printing one "<sha256>  <path>" line per ELF it finds under
// the checkout. The EIL tasks boot firmware ELFs built in the example trees
// (zig-out/arm/<app>.elf or legacy examples/<app>/build/<app>.elf), and the ticket evidence bar is digest
// anchoring: a receipt that says "the suite ran" is worth nothing unless it
// also says WHICH bytes ran. The step that ran them carries the console; this
// step carries the identities, so the two together are the evidence.
//
// The gate takes one or more glob patterns relative to the checkout root,
// exactly as the catalog step reviews them. Patterns may not traverse (no
// ".." segment, no absolute paths); a pattern that matches nothing fails the
// gate, because a silently empty digest list would look like evidence while
// anchoring nothing. Only files ending in .elf are hashed: the gate exists
// for firmware images, and a pattern that sweeps up object files or logs
// should fail loudly rather than dilute the list.
package eildigest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/checkoutartifact"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
)

// Run digests every ELF the argument patterns match under root, writing
// "<sha256>  <path>" lines to stdout, and returns non-zero when a pattern
// matched nothing or the match set is empty.
func Run(_ context.Context, root string, args []string, stdout, _ io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stdout, "eil-digest: no patterns given")
		return 2
	}
	checkout, err := os.OpenRoot(root)
	if err != nil {
		fmt.Fprintf(stdout, "eil-digest: open checkout: %v\n", err)
		return 1
	}
	defer checkout.Close()
	matched := 0
	for _, pattern := range args {
		if !catalog.ValidOutputPattern(pattern) {
			fmt.Fprintf(stdout, "eil-digest: pattern %q is not a checkout-relative glob\n", pattern)
			return 2
		}
		hits, err := fs.Glob(checkout.FS(), pattern)
		if err != nil {
			fmt.Fprintf(stdout, "eil-digest: pattern %q is not a valid glob: %v\n", pattern, err)
			return 2
		}
		patternHits := 0
		for _, rel := range hits {
			if !strings.HasSuffix(rel, ".elf") {
				continue
			}
			sum, err := digestFile(checkout, rel)
			if err != nil {
				fmt.Fprintf(stdout, "eil-digest: %s: %v\n", rel, err)
				return 1
			}
			fmt.Fprintf(stdout, "%s  %s\n", sum, rel)
			matched++
			patternHits++
		}
		if patternHits == 0 {
			fmt.Fprintf(stdout, "eil-digest: pattern %q matched no .elf under the checkout\n", pattern)
			return 1
		}
	}
	if matched == 0 {
		fmt.Fprintln(stdout, "eil-digest: no .elf files matched")
		return 1
	}
	fmt.Fprintf(stdout, "eil-digest: %d elf file(s) digested\n", matched)
	return 0
}

func digestFile(root *os.Root, name string) (string, error) {
	file, err := checkoutartifact.Open(root, name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, protocol.MaxArtifactBytes+1))
	if err != nil {
		return "", err
	}
	if size > protocol.MaxArtifactBytes {
		return "", fmt.Errorf("exceeds artifact size limit")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
