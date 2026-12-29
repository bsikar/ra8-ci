// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/privatefile"
)

const (
	defaultARMBaseURL        = "https://management.azure.com"
	consumptionAPIVersion    = "2023-11-01"
	maxBudgetResponseBytes   = 1 << 20
	maxBudgetLedgerBytes     = 1 << 20
	azureManagementScope     = "https://management.azure.com/.default"
	defaultLinuxVCPUHourly   = 0.0475
	defaultWindowsVCPUHourly = 0.0935
)

var defaultLinuxSKURatesUSD = map[string]float64{
	"Standard_D4alds_v7": 0.190,
	"Standard_D4ads_v7":  0.228,
	"Standard_B2as_v2":   0.0752,
	"Standard_B4as_v2":   0.150,
	"Standard_B4als_v2":  0.133,
	"Standard_B4s_v2":    0.166,
	"Standard_F4s_v2":    0.194,
}

var defaultWindowsSKURatesUSD = map[string]float64{
	"Standard_D4alds_v7": 0.374,
	"Standard_D4ads_v7":  0.412,
	"Standard_B2as_v2":   0.0844,
	"Standard_B4as_v2":   0.169,
	"Standard_B4als_v2":  0.152,
	"Standard_B4s_v2":    0.185,
	"Standard_F4s_v2":    0.378,
}

// AzureBudgetInfo captures the subscription budget metadata returned by
// Microsoft.Consumption/budgets.
type AzureBudgetInfo struct {
	Name         string
	LimitUSD     float64
	CurrentSpend float64
	Unit         string
	PeriodStart  time.Time
	PeriodEnd    time.Time
}

// BudgetAPI queries the Azure Consumption Budgets endpoint.
type BudgetAPI interface {
	GetBudget(ctx context.Context, subscriptionID, budgetName string) (AzureBudgetInfo, error)
}

type armBudgetClient struct {
	cred       azcore.TokenCredential
	httpClient *http.Client
	baseURL    string
}

func newHardenedBudgetHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			IdleConnTimeout:       60 * time.Second,
		},
	}
}

func newARMBudgetClient(cred azcore.TokenCredential) BudgetAPI {
	if cred == nil {
		return nil
	}
	return &armBudgetClient{
		cred:       cred,
		httpClient: newHardenedBudgetHTTPClient(),
		baseURL:    defaultARMBaseURL,
	}
}

func (c *armBudgetClient) GetBudget(ctx context.Context, subscriptionID, budgetName string) (AzureBudgetInfo, error) {
	if c == nil || c.cred == nil {
		return AzureBudgetInfo{}, fmt.Errorf("%w: azure budget client lacks credentials", ErrDenied)
	}
	token, err := c.cred.GetToken(ctx, policy.TokenRequestOptions{
		Scopes: []string{azureManagementScope},
	})
	if err != nil {
		return AzureBudgetInfo{}, fmt.Errorf("%w: acquire ARM token for budget query: %v", ErrDenied, err)
	}
	base := strings.TrimRight(c.baseURL, "/")
	if base == "" {
		base = defaultARMBaseURL
	}
	endpoint := fmt.Sprintf("%s/subscriptions/%s/providers/Microsoft.Consumption/budgets/%s?api-version=%s",
		base, url.PathEscape(subscriptionID), url.PathEscape(budgetName), consumptionAPIVersion)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return AzureBudgetInfo{}, fmt.Errorf("%w: build budget request: %v", ErrInvalid, err)
	}
	req.Header.Set("Authorization", "Bearer "+token.Token)
	req.Header.Set("Accept", "application/json")

	client := c.httpClient
	if client == nil {
		client = newHardenedBudgetHTTPClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return AzureBudgetInfo{}, fmt.Errorf("%w: query azure consumption budget: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBudgetResponseBytes))
	if err != nil {
		return AzureBudgetInfo{}, fmt.Errorf("%w: read azure consumption budget response: %v", ErrUnavailable, err)
	}
	if resp.StatusCode != http.StatusOK {
		switch resp.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return AzureBudgetInfo{}, fmt.Errorf("%w: azure budget query returned HTTP %d: %s", ErrDenied, resp.StatusCode, strings.TrimSpace(string(body)))
		case http.StatusNotFound:
			return AzureBudgetInfo{}, fmt.Errorf("%w: azure budget %q not found (HTTP 404)", ErrNotFound, budgetName)
		default:
			return AzureBudgetInfo{}, fmt.Errorf("%w: azure budget query returned HTTP %d: %s", ErrUnavailable, resp.StatusCode, strings.TrimSpace(string(body)))
		}
	}
	return decodeARMConsumptionBudget(body, budgetName)
}

type armConsumptionBudgetResponse struct {
	Name       string `json:"name"`
	Properties struct {
		Amount       float64 `json:"amount"`
		CurrentSpend struct {
			Amount float64 `json:"amount"`
			Unit   string  `json:"unit"`
		} `json:"currentSpend"`
		TimePeriod struct {
			StartDate string `json:"startDate"`
			EndDate   string `json:"endDate"`
		} `json:"timePeriod"`
	} `json:"properties"`
}

func decodeARMConsumptionBudget(body []byte, fallbackName string) (AzureBudgetInfo, error) {
	var parsed armConsumptionBudgetResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return AzureBudgetInfo{}, fmt.Errorf("%w: decode azure budget response: %v", ErrProtocol, err)
	}
	name := strings.TrimSpace(parsed.Name)
	if name == "" {
		name = fallbackName
	}
	start := parseAzureDate(parsed.Properties.TimePeriod.StartDate)
	end := parseAzureDate(parsed.Properties.TimePeriod.EndDate)
	return AzureBudgetInfo{
		Name:         name,
		LimitUSD:     parsed.Properties.Amount,
		CurrentSpend: parsed.Properties.CurrentSpend.Amount,
		Unit:         strings.TrimSpace(parsed.Properties.CurrentSpend.Unit),
		PeriodStart:  start,
		PeriodEnd:    end,
	}, nil
}

func parseAzureDate(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC()
		}
	}
	return time.Time{}
}

type activeVMUsage struct {
	VMName        string    `json:"vm_name"`
	ReservationID string    `json:"reservation_id,omitempty"`
	Region        string    `json:"region,omitempty"`
	VMSize        string    `json:"vm_size"`
	HourlyRateUSD float64   `json:"hourly_rate_usd"`
	StartedAt     time.Time `json:"started_at"`
}

type budgetLedger struct {
	Version          int                      `json:"version"`
	PeriodStart      time.Time                `json:"period_start"`
	PeriodEnd        time.Time                `json:"period_end"`
	PeriodSpendUSD   float64                  `json:"period_spend_usd"`
	DailyDate        string                   `json:"daily_date"`
	DailySpendUSD    float64                  `json:"daily_spend_usd"`
	AzureReportedUSD float64                  `json:"azure_reported_usd,omitempty"`
	LastPollAt       time.Time                `json:"last_poll_at,omitempty"`
	LastUpdated      time.Time                `json:"last_updated,omitempty"`
	ActiveVMs        map[string]activeVMUsage `json:"active_vms,omitempty"`
}

type budgetTracker struct {
	cfg ProviderConfig
	api BudgetAPI
	now func() time.Time

	mu          sync.Mutex
	ledger      budgetLedger
	ledgerReady bool
	cachedInfo  AzureBudgetInfo
	hasCached   bool
	lastPollAt  time.Time
}

func newBudgetTracker(cfg ProviderConfig, api BudgetAPI, now func() time.Time) *budgetTracker {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &budgetTracker{
		cfg: cfg,
		api: api,
		now: now,
	}
}

func (t *budgetTracker) hourlyRateForSize(vmSize string) float64 {
	vmSize = strings.TrimSpace(vmSize)
	if t.cfg.Budget != nil && len(t.cfg.Budget.SKUHourlyRatesUSD) > 0 {
		if rate, ok := t.cfg.Budget.SKUHourlyRatesUSD[vmSize]; ok && rate > 0 {
			return rate
		}
		for k, rate := range t.cfg.Budget.SKUHourlyRatesUSD {
			if strings.EqualFold(strings.TrimSpace(k), vmSize) && rate > 0 {
				return rate
			}
		}
	}
	defaults := defaultLinuxSKURatesUSD
	perVCPU := defaultLinuxVCPUHourly
	if t.cfg.GuestOS == "windows" {
		defaults = defaultWindowsSKURatesUSD
		perVCPU = defaultWindowsVCPUHourly
	}
	if rate, ok := defaults[vmSize]; ok && rate > 0 {
		return rate
	}
	for k, rate := range defaults {
		if strings.EqualFold(k, vmSize) && rate > 0 {
			return rate
		}
	}
	return float64(inferVCPUs(vmSize, t.cfg.Cores)) * perVCPU
}

func monthPeriodBounds(now time.Time) (time.Time, time.Time) {
	u := now.UTC()
	start := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	return start, start.AddDate(0, 1, 0)
}

func dayBounds(now time.Time) (string, time.Time, time.Time) {
	u := now.UTC()
	start := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	return u.Format("2006-01-02"), start, start.AddDate(0, 0, 1)
}

func overlapDuration(aStart, aEnd, bStart, bEnd time.Time) time.Duration {
	if aEnd.Before(aStart) || !aEnd.After(aStart) || bEnd.Before(bStart) || !bEnd.After(bStart) {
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

func (t *budgetTracker) lockLedgerFile() (func(), error) {
	path := ""
	if t.cfg.Budget != nil {
		path = t.cfg.Budget.LocalLedgerFile
	}
	unlock, err := privatefile.LockFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: lock budget ledger: %v", ErrUnavailable, err)
	}
	return unlock, nil
}

func (t *budgetTracker) loadLedgerLocked(now time.Time) error {
	path := ""
	if t.cfg.Budget != nil {
		path = t.cfg.Budget.LocalLedgerFile
	}
	if path == "" {
		if !t.ledgerReady {
			pStart, pEnd := monthPeriodBounds(now)
			dayStr, _, _ := dayBounds(now)
			t.ledger = budgetLedger{
				Version:     1,
				PeriodStart: pStart,
				PeriodEnd:   pEnd,
				DailyDate:   dayStr,
				ActiveVMs:   make(map[string]activeVMUsage),
			}
			t.ledgerReady = true
		}
		return nil
	}
	if err := privatefile.Check(path); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: budget ledger file policy: %v", ErrDenied, err)
		}
		pStart, pEnd := monthPeriodBounds(now)
		dayStr, _, _ := dayBounds(now)
		t.ledger = budgetLedger{
			Version:     1,
			PeriodStart: pStart,
			PeriodEnd:   pEnd,
			DailyDate:   dayStr,
			ActiveVMs:   make(map[string]activeVMUsage),
		}
		t.ledgerReady = true
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%w: read budget ledger %s: %v", ErrUnavailable, path, err)
	}
	if len(data) > maxBudgetLedgerBytes {
		return fmt.Errorf("%w: budget ledger %s exceeds max size", ErrInvalid, path)
	}
	var loaded budgetLedger
	if len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, &loaded); err != nil {
			return fmt.Errorf("%w: decode budget ledger %s: %v", ErrProtocol, path, err)
		}
	}
	if loaded.Version == 0 {
		loaded.Version = 1
	}
	if loaded.ActiveVMs == nil {
		loaded.ActiveVMs = make(map[string]activeVMUsage)
	}
	if loaded.PeriodStart.IsZero() || !loaded.PeriodEnd.After(loaded.PeriodStart) {
		loaded.PeriodStart, loaded.PeriodEnd = monthPeriodBounds(now)
	}
	if loaded.DailyDate == "" {
		loaded.DailyDate, _, _ = dayBounds(now)
	}
	t.ledger = loaded
	t.ledgerReady = true
	return nil
}

func (t *budgetTracker) saveLedgerLocked(updatedAt time.Time) error {
	if t.cfg.Budget == nil || t.cfg.Budget.LocalLedgerFile == "" {
		return nil
	}
	if updatedAt.IsZero() {
		updatedAt = t.now()
	}
	t.ledger.LastUpdated = updatedAt.UTC()
	path := t.cfg.Budget.LocalLedgerFile
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("%w: create ledger directory: %v", ErrUnavailable, err)
	}
	payload, err := json.MarshalIndent(t.ledger, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	tmp, err := os.CreateTemp(dir, ".budget-ledger-*.tmp")
	if err != nil {
		return fmt.Errorf("%w: create temp budget ledger: %v", ErrUnavailable, err)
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
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

func (t *budgetTracker) reconcileRolloversLocked(now time.Time) bool {
	changed := false
	dayStr, _, _ := dayBounds(now)
	if t.ledger.DailyDate != dayStr {
		t.ledger.DailyDate = dayStr
		t.ledger.DailySpendUSD = 0
		changed = true
	}
	if !t.ledger.PeriodEnd.IsZero() && !now.Before(t.ledger.PeriodEnd) {
		t.ledger.PeriodStart, t.ledger.PeriodEnd = monthPeriodBounds(now)
		t.ledger.PeriodSpendUSD = 0
		t.ledger.AzureReportedUSD = 0
		changed = true
	}
	if t.hasCached && !t.cachedInfo.PeriodStart.IsZero() && t.cachedInfo.PeriodEnd.After(t.cachedInfo.PeriodStart) {
		if t.cachedInfo.PeriodStart.After(t.ledger.PeriodStart) {
			t.ledger.PeriodStart = t.cachedInfo.PeriodStart
			t.ledger.PeriodEnd = t.cachedInfo.PeriodEnd
			t.ledger.PeriodSpendUSD = 0
			t.ledger.AzureReportedUSD = roundCents6(t.cachedInfo.CurrentSpend)
			changed = true
		} else if !t.cachedInfo.PeriodStart.Equal(t.ledger.PeriodStart) || !t.cachedInfo.PeriodEnd.Equal(t.ledger.PeriodEnd) {
			t.ledger.PeriodStart = t.cachedInfo.PeriodStart
			t.ledger.PeriodEnd = t.cachedInfo.PeriodEnd
			changed = true
		}
	}
	return changed
}

func (t *budgetTracker) inflightSpendLocked(now time.Time) (periodUSD float64, dailyUSD float64) {
	_, dayStart, dayEnd := dayBounds(now)
	for _, vm := range t.ledger.ActiveVMs {
		rate := vm.HourlyRateUSD
		if rate <= 0 {
			rate = t.hourlyRateForSize(vm.VMSize)
		}
		if rate <= 0 {
			continue
		}
		pDur := overlapDuration(vm.StartedAt, now, t.ledger.PeriodStart, t.ledger.PeriodEnd)
		dDur := overlapDuration(vm.StartedAt, now, dayStart, dayEnd)
		periodUSD += pDur.Hours() * rate
		dailyUSD += dDur.Hours() * rate
	}
	return periodUSD, dailyUSD
}

func (t *budgetTracker) RecordVMStart(vmName, reservationID, region, vmSize string, startedAt time.Time) error {
	if t == nil || t.cfg.Budget == nil || strings.TrimSpace(vmName) == "" {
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
	if _, exists := t.ledger.ActiveVMs[vmName]; !exists {
		t.ledger.ActiveVMs[vmName] = activeVMUsage{
			VMName:        vmName,
			ReservationID: reservationID,
			Region:        region,
			VMSize:        vmSize,
			HourlyRateUSD: t.hourlyRateForSize(vmSize),
			StartedAt:     startedAt,
		}
	}
	return t.saveLedgerLocked(startedAt)
}

func (t *budgetTracker) RecordVMEnd(vmName, vmSize string, createdAtHint, endedAt time.Time) error {
	if t == nil || t.cfg.Budget == nil || strings.TrimSpace(vmName) == "" {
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
		if createdAtHint.IsZero() {
			return nil
		}
		usage = activeVMUsage{
			VMName:        vmName,
			VMSize:        vmSize,
			HourlyRateUSD: t.hourlyRateForSize(vmSize),
			StartedAt:     createdAtHint.UTC(),
		}
	} else {
		delete(t.ledger.ActiveVMs, vmName)
	}
	rate := usage.HourlyRateUSD
	if rate <= 0 {
		rate = t.hourlyRateForSize(usage.VMSize)
	}
	_, dayStart, dayEnd := dayBounds(endedAt)
	pDur := overlapDuration(usage.StartedAt, endedAt, t.ledger.PeriodStart, t.ledger.PeriodEnd)
	dDur := overlapDuration(usage.StartedAt, endedAt, dayStart, dayEnd)
	t.ledger.PeriodSpendUSD += pDur.Hours() * rate
	t.ledger.DailySpendUSD += dDur.Hours() * rate
	return t.saveLedgerLocked(endedAt)
}

func (t *budgetTracker) FinalizeIfTracked(vmName string, endedAt time.Time) error {
	return t.FinalizeIfTrackedForReservation(vmName, "", endedAt)
}

func (t *budgetTracker) FinalizeIfTrackedForReservation(vmName, reservationID string, endedAt time.Time) error {
	if t == nil || t.cfg.Budget == nil || strings.TrimSpace(vmName) == "" {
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
	rate := usage.HourlyRateUSD
	if rate <= 0 {
		rate = t.hourlyRateForSize(usage.VMSize)
	}
	_, dayStart, dayEnd := dayBounds(endedAt)
	pDur := overlapDuration(usage.StartedAt, endedAt, t.ledger.PeriodStart, t.ledger.PeriodEnd)
	dDur := overlapDuration(usage.StartedAt, endedAt, dayStart, dayEnd)
	t.ledger.PeriodSpendUSD += pDur.Hours() * rate
	t.ledger.DailySpendUSD += dDur.Hours() * rate
	return t.saveLedgerLocked(endedAt)
}

// FinalizeAbsentVMsInRegion finalizes tracked active_vms entries belonging to
// region that are absent from liveVMNames after grace has elapsed (for example
// after a Spot eviction or out-of-band VM deletion), preventing phantom spend
// from accruing indefinitely in the local budget ledger.
func (t *budgetTracker) FinalizeAbsentVMsInRegion(region string, liveVMNames map[string]bool, grace time.Duration, endedAt time.Time) (int, error) {
	if t == nil || t.cfg.Budget == nil || strings.TrimSpace(region) == "" {
		return 0, nil
	}
	if endedAt.IsZero() {
		endedAt = t.now()
	}
	endedAt = endedAt.UTC()
	if grace < 0 {
		grace = 0
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	unlock, err := t.lockLedgerFile()
	if err != nil {
		return 0, err
	}
	defer unlock()
	if err := t.loadLedgerLocked(endedAt); err != nil {
		return 0, err
	}
	t.reconcileRolloversLocked(endedAt)

	finalized := 0
	_, dayStart, dayEnd := dayBounds(endedAt)
	for vmName, usage := range t.ledger.ActiveVMs {
		if !strings.EqualFold(strings.TrimSpace(usage.Region), strings.TrimSpace(region)) {
			continue
		}
		if liveVMNames[vmName] {
			continue
		}
		if !usage.StartedAt.IsZero() && endedAt.Sub(usage.StartedAt) < grace {
			continue
		}
		delete(t.ledger.ActiveVMs, vmName)
		rate := usage.HourlyRateUSD
		if rate <= 0 {
			rate = t.hourlyRateForSize(usage.VMSize)
		}
		pDur := overlapDuration(usage.StartedAt, endedAt, t.ledger.PeriodStart, t.ledger.PeriodEnd)
		dDur := overlapDuration(usage.StartedAt, endedAt, dayStart, dayEnd)
		t.ledger.PeriodSpendUSD += pDur.Hours() * rate
		t.ledger.DailySpendUSD += dDur.Hours() * rate
		finalized++
	}
	if finalized == 0 {
		return 0, nil
	}
	if err := t.saveLedgerLocked(endedAt); err != nil {
		return finalized, err
	}
	return finalized, nil
}

func (t *budgetTracker) CheckBudget(ctx context.Context) (labsupply.BudgetSnapshot, error) {
	if t == nil {
		return labsupply.BudgetSnapshot{
			Provider:  providerName,
			CheckedAt: time.Now().UTC(),
		}, nil
	}
	now := t.now().UTC()
	if t.cfg.Budget == nil {
		return labsupply.BudgetSnapshot{
			Provider:  providerName,
			CheckedAt: now,
		}, nil
	}
	bCfg := t.cfg.Budget

	pollInterval := time.Duration(bCfg.PollIntervalSeconds) * time.Second
	if pollInterval <= 0 {
		pollInterval = time.Duration(defaultBudgetPollSeconds) * time.Second
	}

	// Decide whether an ARM Consumption Budgets HTTP poll is due without holding
	// t.mu or the ledger file lock across the potentially 20s network round-trip.
	t.mu.Lock()
	needPoll := bCfg.BudgetName != "" && t.api != nil && (t.lastPollAt.IsZero() || now.Sub(t.lastPollAt) >= pollInterval)
	t.mu.Unlock()

	var (
		polledInfo AzureBudgetInfo
		apiErr     error
		polled     bool
	)
	if needPoll {
		info, err := t.api.GetBudget(ctx, t.cfg.SubscriptionID, bCfg.BudgetName)
		if err == nil {
			polledInfo = info
			polled = true
		} else {
			apiErr = err
		}
	}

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
	if polled {
		t.cachedInfo = polledInfo
		t.hasCached = true
		t.lastPollAt = now
		t.ledger.AzureReportedUSD = roundCents6(polledInfo.CurrentSpend)
		t.ledger.LastPollAt = now
	}

	rolledOver := t.reconcileRolloversLocked(now)
	localOnlyRefresh := (t.api == nil || bCfg.BudgetName == "") && (t.ledger.LastUpdated.IsZero() || now.Sub(t.ledger.LastUpdated) >= pollInterval)
	if polled || rolledOver || localOnlyRefresh || (apiErr == nil && t.ledger.LastUpdated.IsZero()) {
		if err := t.saveLedgerLocked(now); err != nil {
			return labsupply.BudgetSnapshot{}, err
		}
	}
	inflightPeriod, inflightDaily := t.inflightSpendLocked(now)
	localTracked := roundCents6(t.ledger.PeriodSpendUSD + inflightPeriod)
	dailySpend := roundCents6(t.ledger.DailySpendUSD + inflightDaily)

	azureReported := 0.0
	budgetLimit := bCfg.BudgetLimitUSD
	if t.hasCached {
		azureReported = roundCents6(t.cachedInfo.CurrentSpend)
		if t.cachedInfo.LimitUSD > 0 {
			budgetLimit = t.cachedInfo.LimitUSD
		}
	} else if t.ledger.AzureReportedUSD > 0 {
		azureReported = roundCents6(t.ledger.AzureReportedUSD)
	} else if apiErr != nil && budgetLimit <= 0 && bCfg.MaxSpendUSD <= 0 && bCfg.DailySpendLimitUSD <= 0 {
		return labsupply.BudgetSnapshot{}, apiErr
	}

	effectiveSpend := math.Max(azureReported, localTracked)
	percentUsed := 0.0
	percentRemaining := 0.0
	dollarsRemaining := 0.0
	if budgetLimit > 0 {
		percentUsed = roundCents6((effectiveSpend / budgetLimit) * 100.0)
		percentRemaining = math.Max(0, roundCents6(100.0-percentUsed))
		dollarsRemaining = math.Max(0, roundCents6(budgetLimit-effectiveSpend))
	} else if bCfg.MaxSpendUSD > 0 {
		dollarsRemaining = math.Max(0, roundCents6(bCfg.MaxSpendUSD-effectiveSpend))
	}

	limitReached, limitReason := evaluateBudgetCaps(*bCfg, budgetLimit, effectiveSpend, dailySpend, percentUsed)
	return labsupply.BudgetSnapshot{
		Provider:          providerName,
		BudgetName:        bCfg.BudgetName,
		BudgetLimitUSD:    budgetLimit,
		AzureReportedUSD:  azureReported,
		LocalTrackedUSD:   localTracked,
		EffectiveSpendUSD: effectiveSpend,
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
