// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package github

const (
	// maxActionsJobName bounds the Actions job name a pairing names. It is
	// the limit internal/demand already applies to Event.JobName, restated
	// because a pairing is validated here without an Event in hand.
	maxActionsJobName = 255
)
