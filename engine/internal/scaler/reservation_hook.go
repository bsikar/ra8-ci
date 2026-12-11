// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import "context"

type onReservedContextKey struct{}

// WithOnReserved attaches a callback that fires once an assigned job commits
// or locates its durable runner_vms reservation row.
func WithOnReserved(ctx context.Context, fn func()) context.Context {
	if ctx == nil || fn == nil {
		return ctx
	}
	return context.WithValue(ctx, onReservedContextKey{}, fn)
}

// NotifySlotReserved invokes any reservation-committed callback carried on ctx.
func NotifySlotReserved(ctx context.Context) {
	if ctx == nil {
		return
	}
	if fn, ok := ctx.Value(onReservedContextKey{}).(func()); ok && fn != nil {
		fn()
	}
}
