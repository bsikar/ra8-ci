// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
)

const (
	allowLabSSHRuleName  = "AllowLabSSH"
	allowLabSSHRulePort  = "22"
	allowLabSSHPriority  = int32(100)
	defaultIPCacheTTL    = 5 * time.Minute
	defaultIPHTTPTimeout = 5 * time.Second
	maxPublicIPBodyBytes = 256
)

var defaultPublicIPLookupURLs = []string{
	"https://api.ipify.org",
	"https://checkip.amazonaws.com",
}

type nsgSyncer struct {
	mu            sync.Mutex
	httpClient    *http.Client
	lookupURLs    []string
	cacheTTL      time.Duration
	lastSyncAt    time.Time
	lastSyncCIDR  string
	syncedRegions map[string]time.Time
}

func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newNSGSyncer() *nsgSyncer {
	return &nsgSyncer{
		httpClient: &http.Client{Timeout: defaultIPHTTPTimeout, CheckRedirect: refuseRedirect},
		lookupURLs: slices.Clone(defaultPublicIPLookupURLs),
		cacheTTL:   defaultIPCacheTTL,
	}
}

func validatePublicIPv4CIDR(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty public IP response", ErrInvalid)
	}
	if strings.Contains(trimmed, ":") {
		return "", fmt.Errorf("%w: public IP %q must be dotted IPv4", ErrInvalid, trimmed)
	}
	ip := net.ParseIP(trimmed)
	if ip == nil {
		return "", fmt.Errorf("%w: invalid IP address %q", ErrInvalid, trimmed)
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", fmt.Errorf("%w: IP %q is not IPv4", ErrInvalid, trimmed)
	}
	if !v4.IsGlobalUnicast() || v4.IsPrivate() || v4.IsLoopback() ||
		v4.IsMulticast() || v4.IsUnspecified() || v4.IsLinkLocalUnicast() ||
		v4.IsLinkLocalMulticast() || isNonPublicIPv4Range(v4) {
		return "", fmt.Errorf("%w: IPv4 address %s is not publicly routable", ErrInvalid, v4.String())
	}
	return v4.String() + "/32", nil
}

func isNonPublicIPv4Range(v4 net.IP) bool {
	// Reject 0.0.0.0/8 ("this" network), 100.64.0.0/10 (RFC 6598 CGNAT), and 240.0.0.0/4 (reserved).
	return v4[0] == 0 || (v4[0] == 100 && v4[1]&0xc0 == 64) || v4[0] >= 240
}

func (s *nsgSyncer) fetchPublicIPv4CIDR(ctx context.Context, endpoint string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("%w: build IP lookup request for %s: %v", ErrInvalid, endpoint, err)
	}
	client := s.httpClient
	if client == nil {
		client = &http.Client{Timeout: defaultIPHTTPTimeout, CheckRedirect: refuseRedirect}
	} else {
		copyClient := *client
		copyClient.CheckRedirect = refuseRedirect
		if copyClient.Timeout == 0 {
			copyClient.Timeout = defaultIPHTTPTimeout
		}
		client = &copyClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: query %s: %v", ErrUnavailable, endpoint, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: query %s returned HTTP %d", ErrUnavailable, endpoint, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPublicIPBodyBytes+1))
	if err != nil {
		return "", fmt.Errorf("%w: read %s response: %v", ErrUnavailable, endpoint, err)
	}
	if len(body) > maxPublicIPBodyBytes {
		return "", fmt.Errorf("%w: %s response exceeds %d bytes", ErrInvalid, endpoint, maxPublicIPBodyBytes)
	}
	return validatePublicIPv4CIDR(string(body))
}

func (s *nsgSyncer) detectPublicIPv4CIDR(ctx context.Context) (string, error) {
	urls := s.lookupURLs
	if len(urls) == 0 {
		urls = defaultPublicIPLookupURLs
	}
	var errs []error
	for _, endpoint := range urls {
		cidr, err := s.fetchPublicIPv4CIDR(ctx, endpoint)
		if err == nil {
			return cidr, nil
		}
		errs = append(errs, err)
	}
	return "", fmt.Errorf("%w: all public IPv4 lookup endpoints failed: %v", ErrUnavailable, errors.Join(errs...))
}

func (c *Client) getOrInitNSGSyncer() *nsgSyncer {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nsgSync == nil {
		c.nsgSync = newNSGSyncer()
	}
	return c.nsgSync
}

func (c *Client) ensureLabSSHAccess(ctx context.Context, targetRegion RegionConfig) error {
	if c == nil || !c.cfg.AutoSyncSSHCIDR {
		return nil
	}
	if ctx == nil {
		return fmt.Errorf("%w: nil context", ErrInvalid)
	}
	if c.network == nil {
		return fmt.Errorf("%w: azure network client is nil", ErrInvalid)
	}
	syncer := c.getOrInitNSGSyncer()

	syncer.mu.Lock()
	defer syncer.mu.Unlock()

	now := c.now()
	if syncer.syncedRegions == nil {
		syncer.syncedRegions = make(map[string]time.Time)
	}
	if syncer.cacheTTL > 0 && syncer.lastSyncCIDR != "" {
		if syncedAt, ok := syncer.syncedRegions[targetRegion.Location]; ok && now.Before(syncedAt.Add(syncer.cacheTTL)) {
			return nil
		}
	}

	desiredCIDR := syncer.lastSyncCIDR
	fetchedFresh := false
	if desiredCIDR == "" || syncer.cacheTTL <= 0 || syncer.lastSyncAt.IsZero() || !now.Before(syncer.lastSyncAt.Add(syncer.cacheTTL)) {
		fetched, err := syncer.detectPublicIPv4CIDR(ctx)
		if err != nil {
			return err
		}
		desiredCIDR = fetched
		fetchedFresh = true
	}

	changed, err := c.syncRegionNSGRuleIfChanged(ctx, targetRegion, desiredCIDR)
	if err != nil {
		return err
	}
	if changed {
		for _, region := range c.cfg.Regions {
			if region.Location == targetRegion.Location {
				continue
			}
			if _, err := c.syncRegionNSGRuleIfChanged(ctx, region, desiredCIDR); err != nil {
				return err
			}
		}
	}
	if fetchedFresh {
		if desiredCIDR != syncer.lastSyncCIDR {
			clear(syncer.syncedRegions)
		}
		syncer.lastSyncAt = now
		syncer.lastSyncCIDR = desiredCIDR
	}
	syncer.syncedRegions[targetRegion.Location] = now
	if changed {
		for _, region := range c.cfg.Regions {
			syncer.syncedRegions[region.Location] = now
		}
	}
	return nil
}

func (c *Client) sshPortString() string {
	if c != nil && c.cfg.SSHPort > 0 {
		return strconv.Itoa(c.cfg.SSHPort)
	}
	return allowLabSSHRulePort
}

func (c *Client) nsgTargetForRegion(region RegionConfig) (string, string) {
	rg := region.ResourceGroup
	nsgName := c.cfg.nsgNameForRegion(region)
	if rawID := strings.TrimSpace(region.NSGID); rawID != "" {
		if parsedName := resourceNameFromID(rawID); parsedName != "" {
			nsgName = parsedName
		}
		parts := strings.Split(strings.Trim(rawID, "/"), "/")
		for i := 0; i+1 < len(parts); i++ {
			if strings.EqualFold(parts[i], "resourceGroups") && strings.TrimSpace(parts[i+1]) != "" {
				rg = strings.TrimSpace(parts[i+1])
				break
			}
		}
	}
	return rg, nsgName
}

func (c *Client) syncRegionNSGRuleIfChanged(ctx context.Context, region RegionConfig, desiredCIDR string) (bool, error) {
	rg, nsgName := c.nsgTargetForRegion(region)
	portStr := c.sshPortString()
	rule, err := c.network.GetSecurityRule(ctx, rg, nsgName, allowLabSSHRuleName)
	if err == nil {
		if ruleMatchesLabSSHCIDRPort(rule, desiredCIDR, portStr) {
			return false, nil
		}
	} else if !isNotFoundError(err) {
		return false, classifyAzureError(err)
	}

	_, putErr := c.network.CreateOrUpdateSecurityRule(ctx, rg, nsgName, allowLabSSHRuleName, buildAllowLabSSHRuleForPort(desiredCIDR, portStr))
	if putErr != nil {
		return false, classifyAzureError(putErr)
	}
	return true, nil
}

func ruleMatchesLabSSHCIDR(rule armnetwork.SecurityRule, desiredCIDR string) bool {
	return ruleMatchesLabSSHCIDRPort(rule, desiredCIDR, allowLabSSHRulePort)
}

func ruleMatchesLabSSHCIDRPort(rule armnetwork.SecurityRule, desiredCIDR, portStr string) bool {
	if rule.Properties == nil {
		return false
	}
	p := rule.Properties
	if p.Access == nil || *p.Access != armnetwork.SecurityRuleAccessAllow ||
		p.Direction == nil || *p.Direction != armnetwork.SecurityRuleDirectionInbound ||
		p.Priority == nil || *p.Priority != allowLabSSHPriority ||
		p.Protocol == nil || !strings.EqualFold(string(*p.Protocol), string(armnetwork.SecurityRuleProtocolTCP)) {
		return false
	}
	if !ruleMatchesPort(p, portStr) {
		return false
	}
	src := strings.TrimSpace(ptrStr(p.SourceAddressPrefix))
	if src == desiredCIDR && len(p.SourceAddressPrefixes) == 0 {
		return true
	}
	return src == "" && len(p.SourceAddressPrefixes) == 1 && strings.TrimSpace(ptrStr(p.SourceAddressPrefixes[0])) == desiredCIDR
}

func ruleMatchesPort(p *armnetwork.SecurityRulePropertiesFormat, expectedPort string) bool {
	if expectedPort == "" {
		expectedPort = allowLabSSHRulePort
	}
	port := strings.TrimSpace(ptrStr(p.DestinationPortRange))
	if port == expectedPort && len(p.DestinationPortRanges) == 0 {
		return true
	}
	return port == "" && len(p.DestinationPortRanges) == 1 && strings.TrimSpace(ptrStr(p.DestinationPortRanges[0])) == expectedPort
}

func buildAllowLabSSHRule(sourceCIDR string) armnetwork.SecurityRule {
	return buildAllowLabSSHRuleForPort(sourceCIDR, allowLabSSHRulePort)
}

func buildAllowLabSSHRuleForPort(sourceCIDR, portStr string) armnetwork.SecurityRule {
	if portStr == "" {
		portStr = allowLabSSHRulePort
	}
	return armnetwork.SecurityRule{
		Name: ptr(allowLabSSHRuleName),
		Properties: &armnetwork.SecurityRulePropertiesFormat{
			Access:                   ptr(armnetwork.SecurityRuleAccessAllow),
			Direction:                ptr(armnetwork.SecurityRuleDirectionInbound),
			Priority:                 ptr(allowLabSSHPriority),
			Protocol:                 ptr(armnetwork.SecurityRuleProtocolTCP),
			SourcePortRange:          ptr("*"),
			DestinationPortRange:     ptr(portStr),
			SourceAddressPrefix:      ptr(sourceCIDR),
			DestinationAddressPrefix: ptr("*"),
		},
	}
}
