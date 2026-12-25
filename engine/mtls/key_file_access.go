// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package mtls

import (
	"fmt"
	"os"

	"github.com/bsikar/ra8-ci/engine/privatefile"
)

// checkPrivateKeyFileAccess refuses a key whose open file handle is not
// restricted to its owner on the current platform, avoiding path-swap TOCTOU
// between permission verification and reading the key PEM bytes.
func checkPrivateKeyFileAccess(keyHandle *os.File, keyFile string) error {
	if err := privatefile.CheckFile(keyHandle); err != nil {
		return fmt.Errorf("%w: private key file %s is not owner-only: %v", ErrIdentity, keyFile, err)
	}
	return nil
}
