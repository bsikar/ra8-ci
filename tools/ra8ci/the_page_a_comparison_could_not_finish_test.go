// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package main

import (
	"bytes"
	"errors"
)

// halting accepts a fixed number of bytes and then refuses, the way a closed
// pipe or a full disk does partway through a page. It keeps what it took so a
// test can say which part of the page had already been written when the
// writer gave out.
type halting struct {
	budget int
	taken  bytes.Buffer
}

func (h *halting) Write(p []byte) (int, error) {
	if h.budget <= 0 {
		return 0, errors.New("the reader went away")
	}
	if len(p) > h.budget {
		took, _ := h.taken.Write(p[:h.budget])
		h.budget = 0
		return took, errors.New("the reader went away")
	}
	took, err := h.taken.Write(p)
	h.budget -= took
	return took, err
}
