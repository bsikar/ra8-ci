// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

//go:build !unix

package privatefile

// LockFile is a no-op stub on non-Unix platforms where the local budget ledger
// is not shared across concurrent Linux controller services.
func LockFile(_ string) (func(), error) {
	return func() {}, nil
}
