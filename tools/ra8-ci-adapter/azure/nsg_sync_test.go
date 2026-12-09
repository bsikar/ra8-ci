// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v6"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func newAutoSyncTestClient(t *testing.T, mutate func(*ProviderConfig), urls []string) (*Client, *fakeAzureBackend, *time.Time) {
	t.Helper()
	var cfg ProviderConfig
	if err := json.Unmarshal(baseTestConfigJSON("linux"), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.AutoSyncSSHCIDR = true
	if mutate != nil {
		mutate(&cfg)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	topo, err := (Driver{}).ResolveConfig(raw)
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	parsedCfg := topo.ProviderParsed.(*ProviderConfig)
	backend := newFakeAzureBackend()
	client, err := New(*parsedCfg, topo, backend, backend, newReservationSSHKeyStore())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }
	client.nsgSync.lookupURLs = urls
	return client, backend, &now
}

func testCloneSpecForSlot(client *Client, slot, resID, opID string) scaleset.CloneSpec {
	prof := client.topology.Profiles[slot]
	return scaleset.CloneSpec{
		TemplateID:     client.topology.TemplateID,
		TemplateName:   client.topology.TemplateName,
		TemplateDigest: "0123456789abcdef0123456789abcdef01234567",
		Target: scaleset.Identity{
			InstanceID:          slot,
			Name:                prof.Name,
			Location:            client.topology.Location,
			Scope:               client.topology.Scope,
			Storage:             client.topology.Storage,
			ReservationID:       resID,
			CreationOperationID: opID,
		},
	}
}

func cloneWithTemplate(t *testing.T, client *Client, slot, resID, opID string) (scaleset.Result, error) {
	t.Helper()
	ctx := context.Background()
	tpl, err := client.GetTemplate(ctx, client.topology.TemplateID)
	if err != nil {
		t.Fatalf("GetTemplate: %v", err)
	}
	if err := client.sshKeys.Set(resID, testSSHPubKey); err != nil {
		t.Fatalf("sshKeys.Set: %v", err)
	}
	spec := testCloneSpecForSlot(client, slot, resID, opID)
	spec.TemplateDigest = tpl.ConfigDigest
	return client.Clone(ctx, scaleset.Action{ID: opID}, spec)
}

func TestNSGSyncConfigValidationAndDefaults(t *testing.T) {
	topo, err := (Driver{}).ResolveConfig(baseTestConfigJSON("linux"))
	if err != nil {
		t.Fatalf("ResolveConfig: %v", err)
	}
	cfg := topo.ProviderParsed.(*ProviderConfig)
	if cfg.AutoSyncSSHCIDR {
		t.Fatal("expected AutoSyncSSHCIDR to default to false")
	}
	if cfg.NSGNamePrefix != defaultNSGNamePrefix {
		t.Fatalf("NSGNamePrefix = %q, want %q", cfg.NSGNamePrefix, defaultNSGNamePrefix)
	}

	mutate := func(fn func(*ProviderConfig)) json.RawMessage {
		var c ProviderConfig
		_ = json.Unmarshal(baseTestConfigJSON("linux"), &c)
		fn(&c)
		b, _ := json.Marshal(c)
		return b
	}

	customTopo, err := (Driver{}).ResolveConfig(mutate(func(c *ProviderConfig) {
		c.AutoSyncSSHCIDR = true
		c.NSGNamePrefix = "  custom-nsg-  "
	}))
	if err != nil {
		t.Fatalf("ResolveConfig custom prefix: %v", err)
	}
	customCfg := customTopo.ProviderParsed.(*ProviderConfig)
	if !customCfg.AutoSyncSSHCIDR || customCfg.NSGNamePrefix != "custom-nsg-" {
		t.Fatalf("unexpected custom config: auto=%t prefix=%q", customCfg.AutoSyncSSHCIDR, customCfg.NSGNamePrefix)
	}
	if got := customCfg.nsgNameForRegion(customCfg.Regions[0]); got != "custom-nsg-centralus" {
		t.Fatalf("nsgNameForRegion = %q, want custom-nsg-centralus", got)
	}

	for _, bad := range []string{"-leading-dash", "bad/slash", "has space", strings.Repeat("a", 61)} {
		raw := mutate(func(c *ProviderConfig) { c.NSGNamePrefix = bad })
		if _, err := (Driver{}).ResolveConfig(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("bad prefix %q error = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestValidatePublicIPv4CIDR(t *testing.T) {
	for _, raw := range []string{"203.0.113.42", "  198.51.100.7\n"} {
		got, err := validatePublicIPv4CIDR(raw)
		if err != nil {
			t.Fatalf("validatePublicIPv4CIDR(%q) error = %v", raw, err)
		}
		if !strings.HasSuffix(got, "/32") {
			t.Fatalf("validatePublicIPv4CIDR(%q) = %q, want /32", raw, got)
		}
	}

	invalid := []string{
		"",
		"   \n",
		"not-an-ip",
		"<html>error</html>",
		"2001:db8::1",
		"::ffff:203.0.113.42",
		"10.0.0.1",
		"172.16.0.5",
		"192.168.1.10",
		"127.0.0.1",
		"224.0.0.1",
		"0.0.0.0",
		"0.10.20.30",
		"169.254.169.254",
		"100.64.0.1",
		"240.0.0.1",
		"255.255.255.255",
	}
	for _, raw := range invalid {
		if got, err := validatePublicIPv4CIDR(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("validatePublicIPv4CIDR(%q) = (%q, %v), want ErrInvalid", raw, got, err)
		}
	}
}

func TestNSGSyncCloneIPChangeAndMultiRegionSync(t *testing.T) {
	var hits atomic.Int32
	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("203.0.113.77"))
	}))
	defer ipSrv.Close()

	client, backend, _ := newAutoSyncTestClient(t, nil, []string{ipSrv.URL})
	res, err := cloneWithTemplate(t, client, "az-1", testResID1, testOpID1)
	if err != nil {
		t.Fatalf("Clone error = %v", err)
	}
	if res.VM == nil {
		t.Fatal("expected created VM result")
	}
	if hits.Load() != 1 {
		t.Fatalf("IP lookup hits = %d, want 1", hits.Load())
	}

	if len(backend.putRuleCalls) != 2 {
		t.Fatalf("putRuleCalls = %v, want 2 updates (centralus then eastus2)", backend.putRuleCalls)
	}
	if backend.putRuleCalls[0] != "rg-ra8ci-runners-centralus/nsg-ra8ci-runners-centralus/AllowLabSSH" ||
		backend.putRuleCalls[1] != "rg-ra8ci-runners-eastus2/nsg-ra8ci-runners-eastus2/AllowLabSSH" {
		t.Fatalf("unexpected putRuleCalls order: %v", backend.putRuleCalls)
	}

	for _, region := range []string{"centralus", "eastus2"} {
		rg := "rg-ra8ci-runners-" + region
		nsg := "nsg-ra8ci-runners-" + region
		allow := backend.nsgRules[rg+"/"+nsg+"/AllowLabSSH"]
		if !ruleMatchesLabSSHCIDR(allow, "203.0.113.77/32") {
			t.Fatalf("%s AllowLabSSH not updated cleanly: %+v", region, allow.Properties)
		}
		deny := backend.nsgRules[rg+"/"+nsg+"/DenyInternetInbound"]
		if deny.Properties == nil || *deny.Properties.Priority != 4000 ||
			*deny.Properties.Access != armnetwork.SecurityRuleAccessDeny ||
			ptrStr(deny.Properties.SourceAddressPrefix) != "Internet" {
			t.Fatalf("%s DenyInternetInbound unexpectedly modified: %+v", region, deny.Properties)
		}
	}

	// Custom nsg_name_prefix updates custom NSG names.
	customClient, customBackend, _ := newAutoSyncTestClient(t, func(c *ProviderConfig) {
		c.NSGNamePrefix = "lab-nsg-"
	}, []string{ipSrv.URL})
	customBackend.nsgRules["rg-ra8ci-runners-centralus/lab-nsg-centralus/AllowLabSSH"] = buildAllowLabSSHRule("198.51.100.1/32")
	customBackend.nsgRules["rg-ra8ci-runners-eastus2/lab-nsg-eastus2/AllowLabSSH"] = buildAllowLabSSHRule("198.51.100.1/32")
	if _, err := cloneWithTemplate(t, customClient, "az-1", testResID1, testOpID1); err != nil {
		t.Fatalf("custom prefix Clone error = %v", err)
	}
	if !ruleMatchesLabSSHCIDR(customBackend.nsgRules["rg-ra8ci-runners-centralus/lab-nsg-centralus/AllowLabSSH"], "203.0.113.77/32") ||
		!ruleMatchesLabSSHCIDR(customBackend.nsgRules["rg-ra8ci-runners-eastus2/lab-nsg-eastus2/AllowLabSSH"], "203.0.113.77/32") {
		t.Fatalf("custom prefix NSGs were not updated: %v", customBackend.putRuleCalls)
	}
}

func TestNSGSyncCacheHitNoOpAndTTLExpiry(t *testing.T) {
	var currentIP atomic.Value
	currentIP.Store("203.0.113.77")
	var hits atomic.Int32
	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(currentIP.Load().(string)))
	}))
	defer ipSrv.Close()

	client, backend, now := newAutoSyncTestClient(t, nil, []string{ipSrv.URL})
	if _, err := cloneWithTemplate(t, client, "az-1", testResID1, testOpID1); err != nil {
		t.Fatalf("first Clone error = %v", err)
	}
	if hits.Load() != 1 || len(backend.getRuleCalls) != 2 || len(backend.putRuleCalls) != 2 {
		t.Fatalf("unexpected counts after first Clone: hits=%d gets=%d puts=%d",
			hits.Load(), len(backend.getRuleCalls), len(backend.putRuleCalls))
	}

	// Second Clone within 5m TTL is a full cache-hit no-op (zero HTTP and ARM rule calls).
	*now = now.Add(4 * time.Minute)
	if _, err := cloneWithTemplate(t, client, "az-2", testOpID2, testOpID3); err != nil {
		t.Fatalf("second Clone within TTL error = %v", err)
	}
	if hits.Load() != 1 || len(backend.getRuleCalls) != 2 || len(backend.putRuleCalls) != 2 {
		t.Fatalf("cache-hit should make no calls: hits=%d gets=%d puts=%d",
			hits.Load(), len(backend.getRuleCalls), len(backend.putRuleCalls))
	}

	// Advance past TTL and rotate public IP: sync runs again and updates both regions.
	*now = now.Add(2 * time.Minute)
	currentIP.Store("198.51.100.88")
	if err := client.ensureLabSSHAccess(context.Background(), client.cfg.Regions[0]); err != nil {
		t.Fatalf("post-TTL ensureLabSSHAccess error = %v", err)
	}
	if hits.Load() != 2 || len(backend.putRuleCalls) != 4 {
		t.Fatalf("expected post-TTL re-sync: hits=%d puts=%d", hits.Load(), len(backend.putRuleCalls))
	}
	for _, region := range []string{"centralus", "eastus2"} {
		k := "rg-ra8ci-runners-" + region + "/nsg-ra8ci-runners-" + region + "/AllowLabSSH"
		if !ruleMatchesLabSSHCIDR(backend.nsgRules[k], "198.51.100.88/32") {
			t.Fatalf("post-TTL rule %s not updated", k)
		}
	}
}

func TestNSGSyncUnchangedRuleNoOp(t *testing.T) {
	var hits atomic.Int32
	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("198.51.100.10"))
	}))
	defer ipSrv.Close()

	client, backend, _ := newAutoSyncTestClient(t, nil, []string{ipSrv.URL})
	if _, err := cloneWithTemplate(t, client, "az-1", testResID1, testOpID1); err != nil {
		t.Fatalf("Clone error = %v", err)
	}
	if hits.Load() != 1 || len(backend.getRuleCalls) != 1 || len(backend.putRuleCalls) != 0 {
		t.Fatalf("unchanged rule should skip PUT and remaining regions: hits=%d gets=%d puts=%d",
			hits.Load(), len(backend.getRuleCalls), len(backend.putRuleCalls))
	}

	// Also verify SourceAddressPrefixes (plural) single-element matching works as unchanged no-op.
	client2, backend2, _ := newAutoSyncTestClient(t, nil, []string{ipSrv.URL})
	backend2.nsgRules["rg-ra8ci-runners-centralus/nsg-ra8ci-runners-centralus/AllowLabSSH"] = armnetwork.SecurityRule{
		Name: ptr("AllowLabSSH"),
		Properties: &armnetwork.SecurityRulePropertiesFormat{
			Access:                ptr(armnetwork.SecurityRuleAccessAllow),
			Direction:             ptr(armnetwork.SecurityRuleDirectionInbound),
			Priority:              ptr(int32(100)),
			Protocol:              ptr(armnetwork.SecurityRuleProtocolTCP),
			DestinationPortRanges: []*string{ptr("22")},
			SourceAddressPrefixes: []*string{ptr("198.51.100.10/32")},
		},
	}
	if err := client2.ensureLabSSHAccess(context.Background(), client2.cfg.Regions[0]); err != nil {
		t.Fatalf("plural match ensureLabSSHAccess error = %v", err)
	}
	if len(backend2.putRuleCalls) != 0 {
		t.Fatalf("expected 0 PUTs when plural prefix matches, got %v", backend2.putRuleCalls)
	}
}

func TestNSGSyncMissingRuleCreatesAllowLabSSH(t *testing.T) {
	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.55"))
	}))
	defer ipSrv.Close()

	client, backend, _ := newAutoSyncTestClient(t, nil, []string{ipSrv.URL})
	delete(backend.nsgRules, "rg-ra8ci-runners-centralus/nsg-ra8ci-runners-centralus/AllowLabSSH")
	if _, err := cloneWithTemplate(t, client, "az-1", testResID1, testOpID1); err != nil {
		t.Fatalf("Clone error = %v", err)
	}
	if len(backend.putRuleCalls) != 2 {
		t.Fatalf("expected 2 PUT calls when target AllowLabSSH missing, got %v", backend.putRuleCalls)
	}
	if !ruleMatchesLabSSHCIDR(backend.nsgRules["rg-ra8ci-runners-centralus/nsg-ra8ci-runners-centralus/AllowLabSSH"], "203.0.113.55/32") {
		t.Fatal("missing target AllowLabSSH was not created")
	}
}

func TestNSGSyncPrimaryToFallbackIPLookup(t *testing.T) {
	var primaryHits, fallbackHits atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		primaryHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer primary.Close()

	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fallbackHits.Add(1)
		_, _ = w.Write([]byte("203.0.113.99\n"))
	}))
	defer fallback.Close()

	client, backend, _ := newAutoSyncTestClient(t, nil, []string{primary.URL, fallback.URL})
	if _, err := cloneWithTemplate(t, client, "az-1", testResID1, testOpID1); err != nil {
		t.Fatalf("Clone with fallback error = %v", err)
	}
	if primaryHits.Load() != 1 || fallbackHits.Load() != 1 {
		t.Fatalf("hits = (primary=%d, fallback=%d), want (1, 1)", primaryHits.Load(), fallbackHits.Load())
	}
	if !ruleMatchesLabSSHCIDR(backend.nsgRules["rg-ra8ci-runners-centralus/nsg-ra8ci-runners-centralus/AllowLabSSH"], "203.0.113.99/32") {
		t.Fatal("fallback IP was not applied to AllowLabSSH")
	}

	// Also test fallback when primary returns an invalid private IP.
	badPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("10.0.0.5"))
	}))
	defer badPrimary.Close()
	client2, backend2, _ := newAutoSyncTestClient(t, nil, []string{badPrimary.URL, fallback.URL})
	if err := client2.ensureLabSSHAccess(context.Background(), client2.cfg.Regions[0]); err != nil {
		t.Fatalf("fallback after invalid primary error = %v", err)
	}
	if !ruleMatchesLabSSHCIDR(backend2.nsgRules["rg-ra8ci-runners-centralus/nsg-ra8ci-runners-centralus/AllowLabSSH"], "203.0.113.99/32") {
		t.Fatal("fallback IP was not applied after invalid primary IP")
	}
}

func TestNSGSyncDisabledDoesNothing(t *testing.T) {
	var hits atomic.Int32
	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("203.0.113.77"))
	}))
	defer ipSrv.Close()

	client, backend, _ := newAutoSyncTestClient(t, func(c *ProviderConfig) {
		c.AutoSyncSSHCIDR = false
	}, []string{ipSrv.URL})
	if _, err := cloneWithTemplate(t, client, "az-1", testResID1, testOpID1); err != nil {
		t.Fatalf("Clone error = %v", err)
	}
	if hits.Load() != 0 || len(backend.getRuleCalls) != 0 || len(backend.putRuleCalls) != 0 {
		t.Fatalf("disabled sync should make 0 calls: hits=%d gets=%d puts=%d",
			hits.Load(), len(backend.getRuleCalls), len(backend.putRuleCalls))
	}
}

func TestNSGSyncErrorHandling(t *testing.T) {
	// 1. All IP lookup endpoints fail or return non-public IP -> ErrUnavailable, 0 VMs/NICs/PIPs created.
	badIP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("127.0.0.1"))
	}))
	defer badIP.Close()
	downSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer downSrv.Close()

	client, backend, _ := newAutoSyncTestClient(t, nil, []string{badIP.URL, downSrv.URL})
	if _, err := cloneWithTemplate(t, client, "az-1", testResID1, testOpID1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("failed IP lookup Clone error = %v, want ErrUnavailable", err)
	}
	if len(backend.vms) != 0 || len(backend.nics) != 0 || len(backend.pips) != 0 || len(backend.putRuleCalls) != 0 {
		t.Fatalf("expected 0 resources created on IP lookup failure: vms=%d nics=%d pips=%d puts=%d",
			len(backend.vms), len(backend.nics), len(backend.pips), len(backend.putRuleCalls))
	}
	if !client.nsgSync.lastSyncAt.IsZero() {
		t.Fatal("cache must remain empty after lookup error")
	}

	// 2. GetSecurityRule 403 Forbidden -> ErrDenied, no PUT, no VM created.
	goodIP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.77"))
	}))
	defer goodIP.Close()

	client2, backend2, _ := newAutoSyncTestClient(t, nil, []string{goodIP.URL})
	backend2.getRuleErrByRG["rg-ra8ci-runners-centralus"] = &azcore.ResponseError{StatusCode: http.StatusForbidden, ErrorCode: "AuthorizationFailed"}
	if _, err := cloneWithTemplate(t, client2, "az-1", testResID1, testOpID1); !errors.Is(err, ErrDenied) {
		t.Fatalf("GetSecurityRule 403 error = %v, want ErrDenied", err)
	}
	if len(backend2.putRuleCalls) != 0 || len(backend2.vms) != 0 {
		t.Fatalf("expected no PUT or VM on 403: puts=%d vms=%d", len(backend2.putRuleCalls), len(backend2.vms))
	}

	// 3. CreateOrUpdateSecurityRule failure on target region -> error, no VM, cache unpopulated.
	client3, backend3, _ := newAutoSyncTestClient(t, nil, []string{goodIP.URL})
	backend3.putRuleErrByRG["rg-ra8ci-runners-centralus"] = &azcore.ResponseError{StatusCode: http.StatusInternalServerError, ErrorCode: "InternalError"}
	if _, err := cloneWithTemplate(t, client3, "az-1", testResID1, testOpID1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("target PUT 500 error = %v, want ErrUnavailable", err)
	}
	if len(backend3.vms) != 0 || !client3.nsgSync.lastSyncAt.IsZero() {
		t.Fatalf("expected no VM and empty cache on target PUT error: vms=%d", len(backend3.vms))
	}

	// 4. CreateOrUpdateSecurityRule failure on remaining region -> error, no VM, cache unpopulated so retry works.
	client4, backend4, _ := newAutoSyncTestClient(t, nil, []string{goodIP.URL})
	backend4.putRuleErrByRG["rg-ra8ci-runners-eastus2"] = &azcore.ResponseError{StatusCode: http.StatusForbidden, ErrorCode: "AuthorizationFailed"}
	if _, err := cloneWithTemplate(t, client4, "az-1", testResID1, testOpID1); !errors.Is(err, ErrDenied) {
		t.Fatalf("secondary PUT 403 error = %v, want ErrDenied", err)
	}
	if len(backend4.vms) != 0 || !client4.nsgSync.lastSyncAt.IsZero() {
		t.Fatalf("expected no VM and empty cache on secondary PUT error: vms=%d", len(backend4.vms))
	}

	// Clearing secondary region error allows retry immediately (because cache was not set).
	delete(backend4.putRuleErrByRG, "rg-ra8ci-runners-eastus2")
	if _, err := cloneWithTemplate(t, client4, "az-1", testResID1, testOpID1); err != nil {
		t.Fatalf("retry Clone after clearing secondary error failed: %v", err)
	}

	// 5. Nil context / nil client checks.
	var nilClient *Client
	if err := nilClient.ensureLabSSHAccess(context.Background(), client4.cfg.Regions[0]); err != nil {
		t.Fatalf("nil client ensureLabSSHAccess error = %v, want nil", err)
	}
	if err := client4.ensureLabSSHAccess(nil, client4.cfg.Regions[0]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil context ensureLabSSHAccess error = %v, want ErrInvalid", err)
	}
}
