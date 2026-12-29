// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/privatefile"
)

const (
	maxBudgetLedgerBytes            = 1 << 20
	defaultLinuxSpotVCPUHourly      = 0.015
	defaultWindowsSpotVCPUHourly    = 0.060
	maxConsecutiveBillingPollErrors = 3
)

var defaultLinuxSpotRatesUSD = map[string]float64{
	"e2-standard-4":   0.041,
	"c3-standard-4":   0.056,
	"c3d-standard-4":  0.050,
	"c3d-standard-8":  0.100,
	"c3d-standard-16": 0.200,
}

var defaultWindowsSpotRatesUSD = map[string]float64{
	"e2-standard-4":   0.225,
	"c3-standard-4":   0.240,
	"c3d-standard-4":  0.234,
	"c3d-standard-8":  0.468,
	"c3d-standard-16": 0.936,
}

type activeVMUsage struct {
	Zone          string    `json:"zone"`
	MachineType   string    `json:"machine_type"`
	ReservationID string    `json:"reservation_id,omitempty"`
	HourlyRateUSD float64   `json:"hourly_rate_usd"`
	StartedAt     time.Time `json:"started_at"`
}

type budgetLedger struct {
	Date           string                   `json:"date"`
	PeriodStart    time.Time                `json:"period_start"`
	PeriodEnd      time.Time                `json:"period_end"`
	PeriodSpendUSD float64                  `json:"period_spend_usd"`
	DailyDate      string                   `json:"daily_date"`
	DailySpendUSD  float64                  `json:"daily_spend_usd"`
	BillingEnabled *bool                    `json:"billing_enabled,omitempty"`
	LastPollAt     time.Time                `json:"last_poll_at,omitempty"`
	ActiveVMs      map[string]activeVMUsage `json:"active_vms,omitempty"`
	LastUpdated    time.Time                `json:"last_updated,omitempty"`
}

type budgetTracker struct {
	cfg                   ProviderConfig
	api                   BillingAPI
	now                   func() time.Time
	mu                    sync.Mutex
	lastPollAt            time.Time
	hasCached             bool
	cachedBilling         ProjectBillingInfo
	billingGen            uint64
	consecutivePollErrors int
	ledgerLoaded          bool
	ledger                budgetLedger
}

func newBudgetTracker(cfg ProviderConfig, api BillingAPI, nowFn func() time.Time) *budgetTracker {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &budgetTracker{
		cfg: cfg,
		api: api,
		now: nowFn,
	}
}

func (t *budgetTracker) hourlyRateUSD(machineType string) float64 {
	mt := strings.ToLower(strings.TrimSpace(machineType))
	if t.cfg.Budget != nil {
		for k, v := range t.cfg.Budget.MachineHourlyRatesUSD {
			if strings.EqualFold(k, mt) && v > 0 {
				return v
			}
		}
	}
	if t.cfg.GuestOS == "windows" {
		if r, ok := defaultWindowsSpotRatesUSD[mt]; ok {
			return r
		}
		vcpus, _ := inferMachineResources(mt)
		return float64(vcpus) * defaultWindowsSpotVCPUHourly
	}
	if r, ok := defaultLinuxSpotRatesUSD[mt]; ok {
		return r
	}
	vcpus, _ := inferMachineResources(mt)
	return float64(vcpus) * defaultLinuxSpotVCPUHourly
}

func monthBounds(ts time.Time) (time.Time, time.Time) {
	u := ts.UTC()
	start := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	return start, start.AddDate(0, 1, 0)
}

func dayBounds(ts time.Time) (string, time.Time, time.Time) {
	u := ts.UTC()
	start := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	return u.Format("2006-01-02"), start, start.Add(24 * time.Hour)
}

func overlapDuration(aStart, aEnd, bStart, bEnd time.Time) time.Duration {
	if !aEnd.After(aStart) || !bEnd.After(bStart) {
		return 0
	}
	start := aStart
	if bStart.After(start) {
		start = bStart
	}
	end := aEnd
	if bEnd.Before(end) {
		end = bEnd
	}
	if !end.After(start) {
		return 0
	}
	return end.Sub(start)
}

func (t *budgetTracker) ledgerPath() string {
	if t == nil || t.cfg.Budget == nil {
		return ""
	}
	return strings.TrimSpace(t.cfg.Budget.LocalLedgerFile)
}

func (t *budgetTracker) lockLedgerFile() (func(), error) {
	unlock, err := privatefile.LockFile(t.ledgerPath())
	if err != nil {
		return nil, fmt.Errorf("%w: lock gcp budget ledger: %v", ErrUnavailable, err)
	}
	return unlock, nil
}

func (t *budgetTracker) loadLedgerLocked(now time.Time) error {
	path := t.ledgerPath()
	if path == "" && t.ledgerLoaded {
		return nil
	}
	pStart, pEnd := monthBounds(now)
	dayKey, _, _ := dayBounds(now)
	t.ledger = budgetLedger{
		Date:        dayKey,
		PeriodStart: pStart,
		PeriodEnd:   pEnd,
		DailyDate:   dayKey,
		ActiveVMs:   make(map[string]activeVMUsage),
	}
	if path != "" {
		if err := privatefile.Check(path); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w: budget ledger file policy: %v", ErrDenied, err)
			}
		} else {
			f, openErr := os.Open(path)
			if openErr != nil {
				return fmt.Errorf("%w: read gcp budget ledger %s: %v", ErrUnavailable, path, openErr)
			}
			raw, readErr := io.ReadAll(io.LimitReader(f, maxBudgetLedgerBytes+1))
			_ = f.Close()
			if readErr != nil {
				return fmt.Errorf("%w: read gcp budget ledger %s: %v", ErrUnavailable, path, readErr)
			}
			if len(raw) > maxBudgetLedgerBytes {
				return fmt.Errorf("%w: gcp budget ledger %s exceeds max size", ErrInvalid, path)
			}
			if len(strings.TrimSpace(string(raw))) > 0 {
				var parsed budgetLedger
				if unmErr := json.Unmarshal(raw, &parsed); unmErr != nil {
					return fmt.Errorf("%w: decode gcp budget ledger %s: %v", ErrProtocol, path, unmErr)
				}
				if parsed.ActiveVMs == nil {
					parsed.ActiveVMs = make(map[string]activeVMUsage)
				}
				t.ledger = parsed
			}
		}
	}
	t.ledgerLoaded = true
	return nil
}

func (t *budgetTracker) saveLedgerLocked(updatedAt time.Time) error {
	path := t.ledgerPath()
	if path == "" {
		return nil
	}
	if updatedAt.IsZero() {
		updatedAt = t.now()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("%w: create gcp budget ledger dir: %v", ErrUnavailable, err)
	}
	t.ledger.LastUpdated = updatedAt.UTC()
	data, err := json.MarshalIndent(t.ledger, "", "  ")
	if err != nil {
		return fmt.Errorf("%w: encode gcp budget ledger: %v", ErrInvalid, err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".gcp-budget-ledger-*.tmp")
	if err != nil {
		return fmt.Errorf("%w: create temp gcp budget ledger: %v", ErrUnavailable, err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: chmod temp gcp budget ledger: %v", ErrUnavailable, err)
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: write temp gcp budget ledger: %v", ErrUnavailable, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: sync temp gcp budget ledger: %v", ErrUnavailable, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%w: close temp gcp budget ledger: %v", ErrUnavailable, err)
	}
	if info, lstatErr := os.Lstat(path); lstatErr == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("%w: gcp budget ledger target %s is not a regular file", ErrDenied, path)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("%w: commit gcp budget ledger file: %v", ErrUnavailable, err)
	}
	cleanupTmp = false
	return nil
}

func (t *budgetTracker) reconcileRolloversLocked(now time.Time) bool {
	changed := false
	pStart, pEnd := monthBounds(now)
	dayKey, _, _ := dayBounds(now)
	if t.ledger.PeriodStart.IsZero() || !t.ledger.PeriodEnd.After(t.ledger.PeriodStart) {
		t.ledger.PeriodStart, t.ledger.PeriodEnd = pStart, pEnd
		changed = true
	}
	if !now.Before(t.ledger.PeriodEnd) || now.Before(t.ledger.PeriodStart) {
		t.ledger.PeriodStart, t.ledger.PeriodEnd = pStart, pEnd
		t.ledger.PeriodSpendUSD = 0
		changed = true
		for k, v := range t.ledger.ActiveVMs {
			if v.StartedAt.Before(pStart) {
				v.StartedAt = pStart
				t.ledger.ActiveVMs[k] = v
			}
		}
	}
	if t.ledger.DailyDate != dayKey {
		t.ledger.DailyDate = dayKey
		t.ledger.Date = dayKey
		t.ledger.DailySpendUSD = 0
		changed = true
	}
	return changed
}

func (t *budgetTracker) inflightSpendLocked(now time.Time) (float64, float64) {
	_, dayStart, dayEnd := dayBounds(now)
	var periodAdd, dailyAdd float64
	for _, usage := range t.ledger.ActiveVMs {
		pDur := overlapDuration(usage.StartedAt, now, t.ledger.PeriodStart, t.ledger.PeriodEnd)
		dDur := overlapDuration(usage.StartedAt, now, dayStart, dayEnd)
		periodAdd += pDur.Hours() * usage.HourlyRateUSD
		dailyAdd += dDur.Hours() * usage.HourlyRateUSD
	}
	return periodAdd, dailyAdd
}

func (t *budgetTracker) RecordVMStart(vmName, reservationID, zone, machineType string, startedAt time.Time) error {
	if t == nil || strings.TrimSpace(vmName) == "" {
		return nil
	}
	if startedAt.IsZero() {
		startedAt = t.now()
	}
	startedAt = startedAt.UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	unlock, err := t.lockLedgerFile()
	if err != nil {
		return err
	}
	defer unlock()
	if err := t.loadLedgerLocked(startedAt); err != nil {
		return err
	}
	t.reconcileRolloversLocked(startedAt)
	t.ledger.ActiveVMs[vmName] = activeVMUsage{
		Zone:          zone,
		MachineType:   machineType,
		ReservationID: reservationID,
		HourlyRateUSD: t.hourlyRateUSD(machineType),
		StartedAt:     startedAt,
	}
	return t.saveLedgerLocked(startedAt)
}

func (t *budgetTracker) RecordVMEnd(vmName, machineType string, createdAt, endedAt time.Time) error {
	if t == nil || strings.TrimSpace(vmName) == "" {
		return nil
	}
	if endedAt.IsZero() {
		endedAt = t.now()
	}
	endedAt = endedAt.UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	unlock, err := t.lockLedgerFile()
	if err != nil {
		return err
	}
	defer unlock()
	if err := t.loadLedgerLocked(endedAt); err != nil {
		return err
	}
	t.reconcileRolloversLocked(endedAt)
	usage, exists := t.ledger.ActiveVMs[vmName]
	if !exists {
		if createdAt.IsZero() {
			return nil
		}
		usage = activeVMUsage{
			MachineType:   machineType,
			HourlyRateUSD: t.hourlyRateUSD(machineType),
			StartedAt:     createdAt.UTC(),
		}
	} else {
		delete(t.ledger.ActiveVMs, vmName)
	}
	_, dayStart, dayEnd := dayBounds(endedAt)
	pDur := overlapDuration(usage.StartedAt, endedAt, t.ledger.PeriodStart, t.ledger.PeriodEnd)
	dDur := overlapDuration(usage.StartedAt, endedAt, dayStart, dayEnd)
	t.ledger.PeriodSpendUSD += pDur.Hours() * usage.HourlyRateUSD
	t.ledger.DailySpendUSD += dDur.Hours() * usage.HourlyRateUSD
	return t.saveLedgerLocked(endedAt)
}

func (t *budgetTracker) FinalizeIfTrackedForReservation(vmName, reservationID string, endedAt time.Time) error {
	if t == nil || strings.TrimSpace(vmName) == "" {
		return nil
	}
	if endedAt.IsZero() {
		endedAt = t.now()
	}
	endedAt = endedAt.UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	unlock, err := t.lockLedgerFile()
	if err != nil {
		return err
	}
	defer unlock()
	if err := t.loadLedgerLocked(endedAt); err != nil {
		return err
	}
	t.reconcileRolloversLocked(endedAt)
	usage, exists := t.ledger.ActiveVMs[vmName]
	if !exists {
		return nil
	}
	if reservationID != "" && usage.ReservationID != "" && usage.ReservationID != reservationID {
		return nil
	}
	delete(t.ledger.ActiveVMs, vmName)
	_, dayStart, dayEnd := dayBounds(endedAt)
	pDur := overlapDuration(usage.StartedAt, endedAt, t.ledger.PeriodStart, t.ledger.PeriodEnd)
	dDur := overlapDuration(usage.StartedAt, endedAt, dayStart, dayEnd)
	t.ledger.PeriodSpendUSD += pDur.Hours() * usage.HourlyRateUSD
	t.ledger.DailySpendUSD += dDur.Hours() * usage.HourlyRateUSD
	return t.saveLedgerLocked(endedAt)
}

func (t *budgetTracker) MarkBillingDisabled(now time.Time) {
	if t == nil {
		return
	}
	if now.IsZero() {
		now = t.now()
	}
	now = now.UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cachedBilling.ProjectID = t.cfg.ProjectID
	t.cachedBilling.BillingEnabled = false
	t.hasCached = true
	t.lastPollAt = now
	t.consecutivePollErrors = 0
	t.billingGen++
	unlock, lockErr := t.lockLedgerFile()
	if lockErr == nil {
		defer unlock()
		if err := t.loadLedgerLocked(now); err == nil {
			be := false
			t.ledger.BillingEnabled = &be
			t.ledger.LastPollAt = now
			_ = t.saveLedgerLocked(now)
		}
	}
}

func (t *budgetTracker) CheckBudget(ctx context.Context) (labsupply.BudgetSnapshot, error) {
	return t.CheckBillingAndBudget(ctx, false)
}

func (t *budgetTracker) CheckBillingAndBudget(ctx context.Context, forceBillingCheck bool) (labsupply.BudgetSnapshot, error) {
	if t == nil {
		return labsupply.BudgetSnapshot{Provider: providerName, CheckedAt: time.Now().UTC()}, nil
	}
	if ctx == nil {
		return labsupply.BudgetSnapshot{}, fmt.Errorf("%w: nil context", ErrInvalid)
	}
	pollInterval := time.Duration(defaultBudgetPollSeconds) * time.Second
	if t.cfg.Budget != nil && t.cfg.Budget.PollIntervalSeconds > 0 {
		pollInterval = time.Duration(t.cfg.Budget.PollIntervalSeconds) * time.Second
	}

	pollStart := t.now().UTC()
	t.mu.Lock()
	needPoll := t.api != nil && (forceBillingCheck || !t.hasCached || pollStart.Sub(t.lastPollAt) >= pollInterval)
	pollGen := t.billingGen
	t.mu.Unlock()

	var (
		pollInfo ProjectBillingInfo
		pollErr  error
	)
	if needPoll {
		pollInfo, pollErr = t.api.GetProjectBillingInfo(ctx, t.cfg.ProjectID)
	}

	now := t.now().UTC()
	t.mu.Lock()
	defer t.mu.Unlock()

	unlock, err := t.lockLedgerFile()
	if err != nil {
		return labsupply.BudgetSnapshot{}, err
	}
	defer unlock()

	if err := t.loadLedgerLocked(now); err != nil {
		return labsupply.BudgetSnapshot{}, err
	}

	var apiErr error
	polled := false
	if needPoll {
		if pollErr != nil {
			if isBillingDisabledError(pollErr) {
				if t.billingGen == pollGen {
					t.cachedBilling = ProjectBillingInfo{
						ProjectID:      t.cfg.ProjectID,
						BillingEnabled: false,
					}
					t.hasCached = true
					t.lastPollAt = now
					t.consecutivePollErrors = 0
					t.billingGen++
					be := false
					t.ledger.BillingEnabled = &be
					t.ledger.LastPollAt = now
					polled = true
				}
			} else if t.billingGen == pollGen {
				apiErr = pollErr
				t.consecutivePollErrors++
				maxStale := time.Duration(maxConsecutiveBillingPollErrors) * pollInterval
				cacheStale := !t.hasCached || now.Sub(t.lastPollAt) >= maxStale
				persistent := t.consecutivePollErrors >= maxConsecutiveBillingPollErrors || cacheStale
				if t.cfg.requireBillingEnabledBool() && (forceBillingCheck || persistent) {
					return labsupply.BudgetSnapshot{}, pollErr
				}
			}
		} else if t.billingGen == pollGen {
			t.cachedBilling = pollInfo
			t.hasCached = true
			t.lastPollAt = now
			t.consecutivePollErrors = 0
			t.billingGen++
			be := pollInfo.BillingEnabled
			t.ledger.BillingEnabled = &be
			t.ledger.LastPollAt = now
			polled = true
		}
	}

	rolledOver := t.reconcileRolloversLocked(now)
	localOnlyRefresh := t.api == nil && (t.ledger.LastUpdated.IsZero() || now.Sub(t.ledger.LastUpdated) >= pollInterval)
	if polled || rolledOver || localOnlyRefresh || (apiErr == nil && t.ledger.LastUpdated.IsZero()) {
		if err := t.saveLedgerLocked(now); err != nil {
			return labsupply.BudgetSnapshot{}, err
		}
	}
	inflightPeriod, inflightDaily := t.inflightSpendLocked(now)
	localTracked := roundCents6(t.ledger.PeriodSpendUSD + inflightPeriod)
	dailySpend := roundCents6(t.ledger.DailySpendUSD + inflightDaily)

	var bCfg BudgetConfig
	if t.cfg.Budget != nil {
		bCfg = *t.cfg.Budget
	}
	budgetLimit := bCfg.BudgetLimitUSD
	percentUsed := 0.0
	percentRemaining := 0.0
	dollarsRemaining := 0.0
	if budgetLimit > 0 {
		percentUsed = roundCents6((localTracked / budgetLimit) * 100.0)
		percentRemaining = math.Max(0, roundCents6(100.0-percentUsed))
		dollarsRemaining = math.Max(0, roundCents6(budgetLimit-localTracked))
	} else if bCfg.MaxSpendUSD > 0 {
		dollarsRemaining = math.Max(0, roundCents6(bCfg.MaxSpendUSD-localTracked))
	}

	limitReached, limitReason := t.evaluateBillingKillSwitchLocked()
	if !limitReached {
		limitReached, limitReason = evaluateBudgetCaps(bCfg, budgetLimit, localTracked, dailySpend, percentUsed)
	}

	return labsupply.BudgetSnapshot{
		Provider:          providerName,
		BudgetName:        bCfg.BudgetName,
		BudgetLimitUSD:    budgetLimit,
		LocalTrackedUSD:   localTracked,
		EffectiveSpendUSD: localTracked,
		DailySpendUSD:     dailySpend,
		DailyLimitUSD:     bCfg.DailySpendLimitUSD,
		MaxSpendUSD:       bCfg.MaxSpendUSD,
		MaxBudgetPercent:  bCfg.MaxBudgetPercent,
		DollarsRemaining:  dollarsRemaining,
		PercentUsed:       percentUsed,
		PercentRemaining:  percentRemaining,
		LimitReached:      limitReached,
		LimitReason:       limitReason,
		CheckedAt:         now,
	}, nil
}

func (t *budgetTracker) evaluateBillingKillSwitchLocked() (bool, string) {
	if !t.cfg.requireBillingEnabledBool() {
		return false, ""
	}
	if t.api == nil {
		return true, "GCP Cloud Billing API client unavailable while require_billing_enabled=true"
	}
	if !t.hasCached {
		return true, fmt.Sprintf("GCP project %s billing status unverified", t.cfg.ProjectID)
	}
	if !t.cachedBilling.BillingEnabled {
		return true, fmt.Sprintf("GCP project %s has billingEnabled=false (billing unlinked or kill-switch triggered)", t.cfg.ProjectID)
	}
	if t.cfg.Budget != nil && t.cfg.Budget.BillingAccountName != "" &&
		!strings.EqualFold(t.cachedBilling.BillingAccountName, t.cfg.Budget.BillingAccountName) {
		return true, fmt.Sprintf("GCP project %s billing account %q differs from expected %q",
			t.cfg.ProjectID, t.cachedBilling.BillingAccountName, t.cfg.Budget.BillingAccountName)
	}
	return false, ""
}

func evaluateBudgetCaps(cfg BudgetConfig, budgetLimit, effectiveSpend, dailySpend, percentUsed float64) (bool, string) {
	if cfg.MaxSpendUSD > 0 && effectiveSpend >= cfg.MaxSpendUSD {
		return true, fmt.Sprintf("effective spend $%.4f reached max_spend_usd $%.2f", effectiveSpend, cfg.MaxSpendUSD)
	}
	if cfg.MaxBudgetPercent > 0 && budgetLimit > 0 && percentUsed >= cfg.MaxBudgetPercent {
		return true, fmt.Sprintf("budget usage %.2f%% reached max_budget_percent %.2f%%", percentUsed, cfg.MaxBudgetPercent)
	}
	if cfg.DailySpendLimitUSD > 0 && dailySpend >= cfg.DailySpendLimitUSD {
		return true, fmt.Sprintf("daily UTC spend $%.4f reached daily_spend_limit_usd $%.2f", dailySpend, cfg.DailySpendLimitUSD)
	}
	if budgetLimit > 0 && effectiveSpend >= budgetLimit {
		return true, fmt.Sprintf("effective spend $%.4f reached budget limit $%.2f", effectiveSpend, budgetLimit)
	}
	return false, ""
}

func roundCents6(v float64) float64 {
	return math.Round(v*1e6) / 1e6
}
