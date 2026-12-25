// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

func TestCloudGuardrailOptionsValidation(t *testing.T) {
	zero := CloudGuardrailOptions{}
	if !zero.Valid() || zero.Enabled() || zero.HasCaps() {
		t.Fatalf("zero CloudGuardrailOptions = valid:%v enabled:%v caps:%v, want true/false/false",
			zero.Valid(), zero.Enabled(), zero.HasCaps())
	}

	rateOnly := CloudGuardrailOptions{HourlyCostUSD: 0.19}
	if !rateOnly.Valid() || !rateOnly.Enabled() || rateOnly.HasCaps() {
		t.Fatalf("rate-only CloudGuardrailOptions = valid:%v enabled:%v caps:%v, want true/true/false",
			rateOnly.Valid(), rateOnly.Enabled(), rateOnly.HasCaps())
	}

	full := CloudGuardrailOptions{
		MaxCloudVMs:        6,
		HourlyCostUSD:      0.412,
		DailySpendCapUSD:   25.0,
		MonthlySpendCapUSD: 180.0,
	}
	if !full.Valid() || !full.Enabled() || !full.HasCaps() {
		t.Fatalf("full CloudGuardrailOptions = valid:%v enabled:%v caps:%v, want true/true/true",
			full.Valid(), full.Enabled(), full.HasCaps())
	}

	invalid := []CloudGuardrailOptions{
		{MaxCloudVMs: -1},
		{MaxCloudVMs: 1001},
		{HourlyCostUSD: -0.01},
		{HourlyCostUSD: math.NaN()},
		{HourlyCostUSD: math.Inf(1)},
		{HourlyCostUSD: 1000.01},
		{DailySpendCapUSD: -1},
		{DailySpendCapUSD: math.NaN()},
		{MonthlySpendCapUSD: -1},
		{MonthlySpendCapUSD: math.Inf(-1)},
		{MonthlySpendCapUSD: 1000001},
	}
	for i, cfg := range invalid {
		if cfg.Valid() {
			t.Fatalf("case %d: invalid CloudGuardrailOptions %+v accepted", i, cfg)
		}
	}
}

func TestIsCloudProvider(t *testing.T) {
	if IsCloudProvider("") || IsCloudProvider("proxmox") || IsCloudProvider("hyperv") {
		t.Fatal("empty, proxmox, and hyperv must not be treated as cloud providers")
	}
	for _, prov := range []string{"azure", "gcp", "aws"} {
		if !IsCloudProvider(prov) {
			t.Fatalf("IsCloudProvider(%q) = false, want true", prov)
		}
	}
}

func TestCloudSpendStoreValidation(t *testing.T) {
	ctx := context.Background()
	var nilStore *Store
	if _, err := nilStore.CountActiveCloudRunnerVMs(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil Store.CountActiveCloudRunnerVMs = %v, want ErrInvalid", err)
	}
	if _, err := nilStore.CloudSpendSummary(ctx, time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil Store.CloudSpendSummary = %v, want ErrInvalid", err)
	}

	s := &Store{}
	if _, err := s.CountActiveCloudRunnerVMs(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil pool CountActiveCloudRunnerVMs = %v, want ErrInvalid", err)
	}
	if _, err := s.CloudSpendSummary(ctx, time.Now()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil pool CloudSpendSummary = %v, want ErrInvalid", err)
	}
	in := RunnerVMInput{
		ScaleSetID: 1, JobID: "job-1", RunnerRequestID: 1, WorkflowRunID: 1, WorkflowAttempt: 1,
		Repository: "bsikar/ra8-firmware", WorkflowRef: "refs/heads/dev", CommitSHA: strings.Repeat("a", 40),
		Provider: "azure", InstanceID: "az-01", Location: "centralus", Scope: "sub-1", Storage: "ephemeral",
		Name: "ra8-az-01", TemplateID: "img-1", TemplateName: "tpl-linux", TemplateDigest: strings.Repeat("b", 40),
	}
	if _, _, err := s.ReserveRunnerVMWithGuardrails(ctx, "actor", in, minUnclaimedLease, CloudGuardrailOptions{MaxCloudVMs: -1}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid guardrail ReserveRunnerVMWithGuardrails = %v, want ErrInvalid", err)
	}
}
