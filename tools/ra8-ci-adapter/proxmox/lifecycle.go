// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// The scale-set seam types moved to ra8-ci/scaleset (RA8CI-143); these
// aliases keep the adapter and its callers on the same identities.
type (
	Action                     = scaleset.Action
	CloneSpec                  = scaleset.CloneSpec
	DestroyProof               = scaleset.DestroyProof
	IdleProof                  = scaleset.IdleProof
	Identity                   = scaleset.Identity
	Result                     = scaleset.Result
	TerraformEvidence          = scaleset.TerraformEvidence
	TerraformPreflightNoEffect = scaleset.TerraformPreflightNoEffect
	Template                   = scaleset.Template
	UnknownOutcomeError        = scaleset.UnknownOutcomeError
	VM                         = scaleset.VM
)

func identityMarker(i Identity) string {
	marker := "RA8_CI_RESERVATION=" + i.ReservationID + ";RA8_CI_OPERATION=" + i.CreationOperationID
	if i.RunID != "" {
		marker += ";RA8_LAB_RUN=" + i.RunID
	}
	return marker
}

var (
	diskKeyPattern   = regexp.MustCompile(`^(scsi|virtio|sata)[0-9]+$`)
	netKeyPattern    = regexp.MustCompile(`^net[0-9]+$`)
	digestPattern    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	runMarkerPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

func parseVMID(raw string) (int, error) {
	vmid, err := strconv.Atoi(raw)
	if err != nil || vmid < 9000 || vmid > 999999999 || strconv.Itoa(vmid) != raw {
		return 0, fmt.Errorf("%w: invalid numeric Proxmox VMID %q", ErrInvalid, raw)
	}
	return vmid, nil
}

func (c *Client) validateIdentity(i Identity) (int, error) {
	vmid, err := parseVMID(i.InstanceID)
	if err != nil {
		return 0, err
	}
	if _, ok := c.allowedVMIDs[vmid]; !ok || i.Location != c.node || i.Scope != c.pool ||
		i.Storage != c.storage || !c.validInstanceName(i.Name) ||
		!idPattern.MatchString(i.ReservationID) || !idPattern.MatchString(i.CreationOperationID) ||
		(i.RunID != "" && !runMarkerPattern.MatchString(i.RunID)) {
		return 0, fmt.Errorf("%w: VM reservation outside approved identity", ErrInvalid)
	}
	return vmid, nil
}

type resource struct {
	VMID     int             `json:"vmid"`
	Type     string          `json:"type"`
	Node     string          `json:"node"`
	Name     string          `json:"name"`
	Pool     string          `json:"pool"`
	Status   string          `json:"status"`
	Template json.RawMessage `json:"template"`
	MaxCPU   int             `json:"maxcpu"`
	MaxMem   int64           `json:"maxmem"`
}

func validateAction(a Action) error {
	if !idPattern.MatchString(a.ID) {
		return fmt.Errorf("%w: operation ID must be a canonical UUID", ErrInvalid)
	}
	if a.PriorRequestIssued {
		return &UnknownOutcomeError{OperationID: a.ID, Cause: errors.New("prior request requires reconciliation")}
	}
	return nil
}

// List reports only explicitly allowlisted IDs in the configured pool.
func (c *Client) List(ctx context.Context) ([]VM, error) {
	resources, err := c.resources(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]VM, 0, len(c.allowedVMIDs))
	for _, r := range resources {
		if _, ok := c.allowedVMIDs[r.VMID]; !ok {
			continue
		}
		if r.Type != "qemu" {
			return nil, fmt.Errorf("%w: allowed VM ID is not QEMU", ErrConflict)
		}
		if r.Pool != c.pool {
			return nil, fmt.Errorf("%w: allowed VM ID is in a different pool", ErrConflict)
		}
		if r.Node != c.node {
			return nil, fmt.Errorf("%w: allowed VM ID %d is on node %q, not the configured node", ErrConflict, r.VMID, r.Node)
		}
		template, err := flagRaw(r.Template)
		if err != nil {
			return nil, ErrProtocol
		}
		if template {
			return nil, fmt.Errorf("%w: allowed VM ID %d is a template", ErrConflict, r.VMID)
		}
		if err := checkListedStatus(r); err != nil {
			return nil, err
		}
		result = append(result, VM{
			Identity: Identity{
				InstanceID: strconv.Itoa(r.VMID),
				Location:   r.Node,
				Scope:      r.Pool,
				Name:       r.Name,
			},
			Status: r.Status,
		})
	}
	sort.Slice(result, func(a, b int) bool { return result[a].Identity.InstanceID < result[b].Identity.InstanceID })
	return result, nil
}

// GetTemplate reads the reviewed source template without admitting it as a guest.
func (c *Client) GetTemplate(ctx context.Context, templateID string) (Template, error) {
	if c == nil {
		return Template{}, ErrInvalid
	}
	vmid, err := parseVMID(templateID)
	if err != nil {
		return Template{}, err
	}
	if _, allowed := c.templateVMIDs[vmid]; !allowed {
		return Template{}, ErrInvalid
	}
	resources, err := c.resources(ctx)
	if err != nil {
		return Template{}, err
	}
	entry, exists := resources[vmid]
	flag, flagErr := flagRaw(entry.Template)
	if !exists || flagErr != nil || entry.Type != "qemu" || entry.Node != c.node ||
		entry.Pool != c.pool || entry.Status != "stopped" || !flag || entry.Name == "" {
		return Template{}, fmt.Errorf("%w: source template is not the stopped protected template", ErrConflict)
	}
	var config map[string]json.RawMessage
	if _, err := c.request(ctx, http.MethodGet, vmPath(c.node, vmid)+"/config", nil, &config); err != nil {
		return Template{}, err
	}
	name, nameErr := stringField(config, "name")
	digest, digestErr := stringField(config, "digest")
	isTemplate, templateErr := boolField(config, "template")
	if nameErr != nil || digestErr != nil || templateErr != nil || !isTemplate || name != entry.Name ||
		!digestPattern.MatchString(digest) {
		return Template{}, fmt.Errorf("%w: source template config identity is invalid", ErrConflict)
	}
	return Template{
		ID: strconv.Itoa(vmid), Location: entry.Node, Scope: entry.Pool,
		Name: name, Status: entry.Status, Template: isTemplate, ConfigDigest: digest,
	}, nil
}

// NetworkPresent reports whether Proxmox currently sees the named configured
// bridge active on the client's pinned node.
func (c *Client) NetworkPresent(ctx context.Context, name string) (bool, error) {
	if c == nil {
		return false, ErrInvalid
	}
	if _, allowed := c.bridges[name]; !allowed {
		return false, ErrInvalid
	}
	var interfaces []struct {
		Name   string `json:"iface"`
		Type   string `json:"type"`
		Active int    `json:"active"`
	}
	path := "/nodes/" + url.PathEscape(c.node) + "/network"
	if _, err := c.request(ctx, http.MethodGet, path, nil, &interfaces); err != nil {
		return false, err
	}
	for _, iface := range interfaces {
		if iface.Name == name && iface.Type == "bridge" && iface.Active == 1 {
			return true, nil
		}
	}
	return false, nil
}

func (c *Client) measurePoolUsage(resources map[int]resource) (freeAllowed, activeVMs, activeVCPUs, activeMemoryMB int) {
	for vmid := range c.allowedVMIDs {
		if _, occupied := resources[vmid]; !occupied {
			freeAllowed++
		}
	}
	for _, r := range resources {
		if r.Type != "qemu" || r.Node != c.node || r.Pool != c.pool {
			continue
		}
		if isTpl, err := flagRaw(r.Template); err == nil && isTpl {
			continue
		}
		activeVMs++
		vcpus := r.MaxCPU
		if vcpus <= 0 {
			vcpus = c.defaultCores
		}
		activeVCPUs += vcpus
		memMB := int(r.MaxMem / (1024 * 1024))
		if memMB <= 0 {
			memMB = c.defaultMemoryMB
		}
		activeMemoryMB += memMB
	}
	return freeAllowed, activeVMs, activeVCPUs, activeMemoryMB
}

func (c *Client) currentCommitGen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.commitGen
}

func (c *Client) resourcesWithGen(ctx context.Context) (map[int]resource, uint64, error) {
	snapGen := c.currentCommitGen()
	resources, err := c.resources(ctx)
	if err != nil {
		return nil, 0, err
	}
	return resources, snapGen, nil
}

func (c *Client) effectiveUsageLocked(resources map[int]resource, snapGen uint64) (freeAllowed, effVMs, effVCPUs, effMemMB int) {
	freeAllowed, effVMs, effVCPUs, effMemMB = c.measurePoolUsage(resources)
	counted := make(map[int]bool, len(c.pendingClones)+len(c.activeLocalVMs))
	addExtra := func(vmid, cores, memMB int) {
		if _, measured := resources[vmid]; measured || counted[vmid] {
			return
		}
		counted[vmid] = true
		effVMs++
		effVCPUs += cores
		effMemMB += memMB
		if _, allowed := c.allowedVMIDs[vmid]; allowed && freeAllowed > 0 {
			freeAllowed--
		}
	}
	for _, p := range c.pendingClones {
		addExtra(p.vmid, p.cores, p.memoryMB)
	}
	for vmid, rec := range c.activeLocalVMs {
		if _, measured := resources[vmid]; measured {
			continue
		}
		if rec.gen <= snapGen {
			delete(c.activeLocalVMs, vmid)
			continue
		}
		addExtra(vmid, rec.cores, rec.memoryMB)
	}
	return freeAllowed, effVMs, effVCPUs, effMemMB
}

// AvailableSlots returns how many additional runner VMs can currently be
// launched on this Proxmox node/pool without exceeding free allowed_vmids,
// max_concurrent_vms, max_total_vcpus, or max_total_memory_mb.
func (c *Client) AvailableSlots(ctx context.Context) (int, error) {
	if c == nil || ctx == nil {
		return 0, ErrInvalid
	}
	resources, snapGen, err := c.resourcesWithGen(ctx)
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	freeAllowed, effVMs, effVCPUs, effMemMB := c.effectiveUsageLocked(resources, snapGen)
	c.mu.Unlock()

	avail := freeAllowed
	if c.maxConcurrentVMs > 0 {
		rem := c.maxConcurrentVMs - effVMs
		if rem < 0 {
			rem = 0
		}
		if rem < avail {
			avail = rem
		}
	}
	if c.maxTotalVCPUs > 0 && c.defaultCores > 0 {
		remVCPUs := c.maxTotalVCPUs - effVCPUs
		rem := 0
		if remVCPUs > 0 {
			rem = remVCPUs / c.defaultCores
		}
		if rem < avail {
			avail = rem
		}
	}
	if c.maxTotalMemoryMB > 0 && c.defaultMemoryMB > 0 {
		remMem := c.maxTotalMemoryMB - effMemMB
		rem := 0
		if remMem > 0 {
			rem = remMem / c.defaultMemoryMB
		}
		if rem < avail {
			avail = rem
		}
	}
	if avail < 0 {
		return 0, nil
	}
	return avail, nil
}

func (c *Client) acquireCloneCapacity(targetVMID int, resources map[int]resource, snapGen uint64) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.pendingClones {
		if p.vmid == targetVMID {
			return 0, fmt.Errorf("%w: VMID %d already has a clone in progress", ErrConflict, targetVMID)
		}
	}
	if rec, ok := c.activeLocalVMs[targetVMID]; ok && rec.gen > snapGen {
		return 0, fmt.Errorf("%w: VMID %d was already cloned concurrently", ErrConflict, targetVMID)
	}
	_, effVMs, effVCPUs, effMemMB := c.effectiveUsageLocked(resources, snapGen)
	if c.maxConcurrentVMs > 0 && effVMs >= c.maxConcurrentVMs {
		return 0, fmt.Errorf("%w: proxmox node %s pool %s max_concurrent_vms (%d) reached (%d active)",
			ErrUnavailable, c.node, c.pool, c.maxConcurrentVMs, effVMs)
	}
	if c.maxTotalVCPUs > 0 && effVCPUs+c.defaultCores > c.maxTotalVCPUs {
		return 0, fmt.Errorf("%w: proxmox node %s pool %s max_total_vcpus (%d) reached (%d active + %d requested)",
			ErrUnavailable, c.node, c.pool, c.maxTotalVCPUs, effVCPUs, c.defaultCores)
	}
	if c.maxTotalMemoryMB > 0 && effMemMB+c.defaultMemoryMB > c.maxTotalMemoryMB {
		return 0, fmt.Errorf("%w: proxmox node %s pool %s max_total_memory_mb (%d) reached (%d active + %d requested)",
			ErrUnavailable, c.node, c.pool, c.maxTotalMemoryMB, effMemMB, c.defaultMemoryMB)
	}
	c.nextPendingToken++
	token := c.nextPendingToken
	c.pendingClones[token] = pendingCloneUsage{
		vmid:     targetVMID,
		cores:    c.defaultCores,
		memoryMB: c.defaultMemoryMB,
	}
	return token, nil
}

func (c *Client) releasePendingClone(token uint64) {
	c.mu.Lock()
	delete(c.pendingClones, token)
	c.mu.Unlock()
}

func (c *Client) commitPendingClone(token uint64, vmid int) {
	c.mu.Lock()
	delete(c.pendingClones, token)
	c.commitGen++
	c.activeLocalVMs[vmid] = localVMUsage{
		cores:    c.defaultCores,
		memoryMB: c.defaultMemoryMB,
		gen:      c.commitGen,
	}
	c.mu.Unlock()
}

func (c *Client) clearLocalVM(vmid int) {
	c.mu.Lock()
	delete(c.activeLocalVMs, vmid)
	c.mu.Unlock()
}

// OccupiedInstances returns sorted cluster-wide VMID strings so allocation
// refuses an occupied slot before OpenTofu discovers a collision.
func (c *Client) OccupiedInstances(ctx context.Context) ([]string, error) {
	if c == nil {
		return nil, ErrInvalid
	}
	resources, err := c.resources(ctx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(resources))
	for vmid := range resources {
		ids = append(ids, strconv.Itoa(vmid))
	}
	sort.Strings(ids)
	return ids, nil
}

func (c *Client) resources(ctx context.Context) (map[int]resource, error) {
	var entries []resource
	if _, err := c.request(ctx, http.MethodGet, "/cluster/resources?type=vm", nil, &entries); err != nil {
		return nil, err
	}
	result := make(map[int]resource, len(entries))
	for _, entry := range entries {
		if entry.VMID < 100 || entry.VMID > 999999999 || entry.Type == "" {
			return nil, ErrProtocol
		}
		if _, duplicate := result[entry.VMID]; duplicate {
			return nil, fmt.Errorf("%w: duplicate cluster VM ID", ErrProtocol)
		}
		result[entry.VMID] = entry
	}
	return result, nil
}

// Get rechecks node, pool, name, creation marker, disk storage, and VM state.
func (c *Client) Get(ctx context.Context, identity Identity) (VM, error) {
	vmid, err := c.validateIdentity(identity)
	if err != nil {
		return VM{}, err
	}
	resources, err := c.resources(ctx)
	if err != nil {
		return VM{}, err
	}
	r, exists := resources[vmid]
	if !exists {
		return VM{}, ErrNotFound
	}
	return c.inspect(ctx, vmid, identity, r)
}

// ClearInheritedProtection removes only the protection flag from a verified
// disposable clone in the configured node, pool, and allowed VMID set.
func (c *Client) ClearInheritedProtection(ctx context.Context, identity Identity) error {
	vmid, err := c.validateIdentity(identity)
	if err != nil {
		return fmt.Errorf("protection clear refused: %w", err)
	}
	if !runMarkerPattern.MatchString(identity.RunID) {
		return errors.New("protection clear refused: run marker check failed")
	}
	vm, err := c.Get(ctx, identity)
	if err != nil {
		return fmt.Errorf("protection clear refused: guest identity or marker check failed: %w", err)
	}
	if vm.Status != "stopped" {
		return fmt.Errorf("protection clear refused: stopped check failed (status %q)", vm.Status)
	}
	if vm.Locked {
		return errors.New("protection clear refused: lock check failed (guest is locked)")
	}
	if !vm.Protected {
		return nil
	}
	form := url.Values{"delete": {"protection"}}
	if _, err := c.request(ctx, http.MethodPut, vmPath(identity.Location, vmid)+"/config", form, nil); err != nil {
		return fmt.Errorf("clear inherited guest protection: %w", err)
	}
	verified, err := c.Get(ctx, identity)
	if err != nil {
		return fmt.Errorf("verify cleared guest protection: %w", err)
	}
	if verified.Protected {
		return errors.New("verify cleared guest protection: protection remains enabled")
	}
	return nil
}

func (c *Client) inspect(ctx context.Context, vmid int, identity Identity, r resource) (VM, error) {
	resourceTemplate, flagErr := flagRaw(r.Template)
	if flagErr != nil || r.Type != "qemu" {
		return VM{}, fmt.Errorf("%w: cluster identity differs from reservation", ErrConflict)
	}
	if r.Node != identity.Location || r.Pool != identity.Scope {
		return VM{}, fmt.Errorf("%w: guest location or pool differs from reservation", ErrConflict)
	}
	if r.Name != identity.Name {
		return VM{}, fmt.Errorf("%w: guest name differs from reservation: %w", ErrSettling, ErrConflict)
	}
	if resourceTemplate {
		return VM{}, fmt.Errorf("%w: target is a template", ErrConflict)
	}
	var config map[string]json.RawMessage
	if _, err := c.request(ctx, http.MethodGet, vmPath(identity.Location, vmid)+"/config", nil, &config); err != nil {
		return VM{}, err
	}
	if desc, err := stringField(config, "description"); err != nil || desc != identityMarker(identity) {
		return VM{}, fmt.Errorf("%w: reservation marker mismatch", ErrConflict)
	}
	if name, err := stringField(config, "name"); err != nil || name != identity.Name {
		return VM{}, fmt.Errorf("%w: configuration name mismatch", ErrConflict)
	}
	digest, err := stringField(config, "digest")
	if err != nil || !digestPattern.MatchString(digest) {
		return VM{}, ErrProtocol
	}
	protected, err := boolField(config, "protection")
	if err != nil {
		return VM{}, ErrProtocol
	}
	if template, err := boolField(config, "template"); err != nil || template {
		return VM{}, fmt.Errorf("%w: target became a template", ErrConflict)
	}
	lock, err := optionalStringField(config, "lock")
	if err != nil {
		return VM{}, ErrProtocol
	}
	if err := c.checkInspectDevices(config, identity.Storage); err != nil {
		return VM{}, err
	}
	return c.readCurrentVMStatus(ctx, vmid, identity, r.Status, digest, protected, lock)
}

func (c *Client) checkInspectDevices(config map[string]json.RawMessage, storage string) error {
	if err := checkDisks(config, storage, "reservation"); err != nil {
		return err
	}
	if err := checkAttachedVolumes(config, storage, "reservation"); err != nil {
		return err
	}
	if err := c.checkNetworks(config, "reservation"); err != nil {
		return err
	}
	return checkNoHostDevices(config, "reservation")
}

func (c *Client) readCurrentVMStatus(ctx context.Context, vmid int, identity Identity, listedStatus, digest string, protected bool, lock string) (VM, error) {
	var state struct {
		VMID   int    `json:"vmid"`
		Status string `json:"status"`
	}
	if _, err := c.request(ctx, http.MethodGet, vmPath(identity.Location, vmid)+"/status/current", nil, &state); err != nil {
		return VM{}, err
	}
	if state.VMID != vmid || (state.Status != "running" && state.Status != "stopped") || (listedStatus != "" && listedStatus != state.Status) {
		return VM{}, fmt.Errorf("%w: inconsistent VM status: %w", ErrSettling, ErrProtocol)
	}
	return VM{
		Identity: identity, Status: state.Status, ConfigDigest: digest,
		Protected: protected, Locked: lock != "", Lock: lock,
	}, nil
}

func (c *Client) checkNetworks(config map[string]json.RawMessage, subject string) error {
	found := false
	for key, raw := range config {
		if !netKeyPattern.MatchString(key) {
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return ErrProtocol
		}
		bridge, ok := bridgeOf(value)
		if !ok {
			return fmt.Errorf("%w: %s interface %s declares no bridge", ErrConflict, subject, key)
		}
		if _, approved := c.bridges[bridge]; !approved {
			return fmt.Errorf("%w: %s interface %s is on unreviewed bridge %q", ErrConflict, subject, key, bridge)
		}
		found = true
	}
	if !found {
		return fmt.Errorf("%w: %s has no interface on an approved bridge", ErrConflict, subject)
	}
	return nil
}

func bridgeOf(value string) (string, bool) {
	for _, field := range strings.Split(value, ",") {
		name, setting, ok := strings.Cut(field, "=")
		if ok && name == "bridge" {
			return setting, setting != ""
		}
	}
	return "", false
}

func stringField(values map[string]json.RawMessage, key string) (string, error) {
	raw, ok := values[key]
	if !ok {
		return "", ErrProtocol
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", ErrProtocol
	}
	return value, nil
}

func optionalStringField(values map[string]json.RawMessage, key string) (string, error) {
	if _, ok := values[key]; !ok {
		return "", nil
	}
	return stringField(values, key)
}

func boolField(values map[string]json.RawMessage, key string) (bool, error) {
	raw, ok := values[key]
	if !ok {
		return false, nil
	}
	return flagRaw(raw)
}

func flagRaw(raw json.RawMessage) (bool, error) {
	if len(raw) == 0 {
		return false, nil
	}
	switch string(raw) {
	case "true", "1", `"1"`:
		return true, nil
	case "false", "0", `"0"`:
		return false, nil
	default:
		return false, ErrProtocol
	}
}

// Clone sends at most one full-clone request for a durable operation intent.
func (c *Client) Clone(ctx context.Context, action Action, spec CloneSpec) (Result, error) {
	targetVMID, err := c.validateIdentity(spec.Target)
	if err != nil {
		return Result{}, err
	}
	if err := validateAction(action); err != nil {
		return Result{}, err
	}
	if action.ID != spec.Target.CreationOperationID {
		return Result{}, fmt.Errorf("%w: clone operation does not match the reservation creation marker", ErrInvalid)
	}
	tplVMID, err := parseVMID(spec.TemplateID)
	if err != nil {
		return Result{}, err
	}
	if _, ok := c.templateVMIDs[tplVMID]; !ok || tplVMID == targetVMID ||
		!scaleset.ValidVMName(spec.TemplateName) || !digestPattern.MatchString(spec.TemplateDigest) {
		return Result{}, fmt.Errorf("%w: source template not approved", ErrInvalid)
	}
	opCtx, cancel := context.WithTimeout(ctx, c.operationTimeout)
	defer cancel()
	resources, snapGen, err := c.resourcesWithGen(opCtx)
	if err != nil {
		return Result{}, err
	}
	if existing, ok := resources[targetVMID]; ok {
		vm, err := c.inspect(opCtx, targetVMID, spec.Target, existing)
		if err != nil {
			return Result{}, err
		}
		if vm.Locked {
			return Result{}, &UnknownOutcomeError{OperationID: action.ID, Cause: ErrConflict}
		}
		return Result{VM: &vm, AlreadySatisfied: true}, nil
	}
	if err := c.verifyCloneTemplate(opCtx, resources, tplVMID, spec); err != nil {
		return Result{}, err
	}
	token, err := c.acquireCloneCapacity(targetVMID, resources, snapGen)
	if err != nil {
		return Result{}, err
	}
	defer c.releasePendingClone(token)
	form := url.Values{
		"newid": {strconv.Itoa(targetVMID)}, "name": {spec.Target.Name},
		"description": {identityMarker(spec.Target)}, "full": {"1"},
		"pool": {c.pool}, "storage": {c.storage},
	}
	res, err := c.mutateAndVerify(opCtx, action, http.MethodPost, vmPath(c.node, tplVMID)+"/clone", form, spec.Target, targetVMID, "clone")
	if err == nil {
		c.commitPendingClone(token, targetVMID)
	}
	return res, err
}

func (c *Client) verifyCloneTemplate(ctx context.Context, resources map[int]resource, tplVMID int, spec CloneSpec) error {
	template, ok := resources[tplVMID]
	templateFlag, flagErr := flagRaw(template.Template)
	if !ok || flagErr != nil || template.Type != "qemu" || template.Node != c.node ||
		template.Name != spec.TemplateName || !templateFlag || template.Status != "stopped" {
		return fmt.Errorf("%w: source template identity mismatch", ErrConflict)
	}
	var sourceConfig map[string]json.RawMessage
	if _, err := c.request(ctx, http.MethodGet, vmPath(c.node, tplVMID)+"/config", nil, &sourceConfig); err != nil {
		return err
	}
	sourceDigest, digestErr := stringField(sourceConfig, "digest")
	sourceName, nameErr := stringField(sourceConfig, "name")
	sourceTemplate, templateErr := boolField(sourceConfig, "template")
	if digestErr != nil || nameErr != nil || templateErr != nil ||
		sourceDigest != spec.TemplateDigest || sourceName != spec.TemplateName || !sourceTemplate {
		return fmt.Errorf("%w: reviewed source template digest or identity changed", ErrConflict)
	}
	if err := c.checkNetworks(sourceConfig, "source template"); err != nil {
		return err
	}
	if err := checkNoHostDevices(sourceConfig, "source template"); err != nil {
		return err
	}
	return checkAttachedVolumes(sourceConfig, c.storage, "source template")
}

// Start requires an exact existing reservation and sends no force/skiplock flag.
func (c *Client) Start(ctx context.Context, action Action, identity Identity) (Result, error) {
	if err := validateAction(action); err != nil {
		return Result{}, err
	}
	vmid, err := c.validateIdentity(identity)
	if err != nil {
		return Result{}, err
	}
	opCtx, cancel := context.WithTimeout(ctx, c.operationTimeout)
	defer cancel()
	vm, err := c.Get(opCtx, identity)
	if err != nil || vm.Locked {
		if err != nil {
			return Result{}, err
		}
		return Result{}, ErrConflict
	}
	if vm.Status == "running" {
		return Result{VM: &vm, AlreadySatisfied: true}, nil
	}
	return c.mutateAndVerify(opCtx, action, http.MethodPost, vmPath(c.node, vmid)+"/status/start", url.Values{}, identity, vmid, "start")
}

func validateIdleProof(identity Identity, proof IdleProof, now time.Time) error {
	if proof.InstanceID != identity.InstanceID || proof.ReservationID != identity.ReservationID ||
		!idPattern.MatchString(proof.EvidenceID) || !proof.Drained || !proof.NoActiveJob || !idleProofIsFresh(proof, now) {
		return fmt.Errorf("%w: fresh durable drain and idle evidence required", ErrInvalid)
	}
	return nil
}

// Stop is a hard VM stop after durable drain evidence.
func (c *Client) Stop(ctx context.Context, action Action, identity Identity, proof IdleProof) (Result, error) {
	if err := validateAction(action); err != nil {
		return Result{}, err
	}
	if err := validateIdleProof(identity, proof, time.Now()); err != nil {
		return Result{}, err
	}
	vmid, err := c.validateIdentity(identity)
	if err != nil {
		return Result{}, err
	}
	opCtx, cancel := context.WithTimeout(ctx, c.operationTimeout)
	defer cancel()
	vm, err := c.Get(opCtx, identity)
	if err != nil || vm.Locked {
		if err != nil {
			return Result{}, err
		}
		return Result{}, ErrConflict
	}
	if vm.Status == "stopped" {
		return Result{VM: &vm, AlreadySatisfied: true}, nil
	}
	if err := checkIdleProofStillFresh(proof, time.Now()); err != nil {
		return Result{}, err
	}
	return c.mutateAndVerify(opCtx, action, http.MethodPost, vmPath(c.node, vmid)+"/status/stop", url.Values{}, identity, vmid, "stop")
}

// Destroy refuses templates, running/protected/locked guests, stale evidence, and drift.
func (c *Client) Destroy(ctx context.Context, action Action, identity Identity, proof DestroyProof) (Result, error) {
	if err := validateAction(action); err != nil {
		return Result{}, err
	}
	if err := validateIdleProof(identity, proof.IdleProof, time.Now()); err != nil ||
		!idPattern.MatchString(proof.ApprovalID) || !digestPattern.MatchString(proof.ExpectedConfigDigest) ||
		!proof.RunnerDeregistered || !proof.StateReconciled {
		return Result{}, fmt.Errorf("%w: reviewed cleanup proof required", ErrInvalid)
	}
	vmid, err := c.validateIdentity(identity)
	if err != nil {
		return Result{}, err
	}
	opCtx, cancel := context.WithTimeout(ctx, c.operationTimeout)
	defer cancel()
	vm, err := c.Get(opCtx, identity)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			c.clearLocalVM(vmid)
			return Result{AlreadySatisfied: true}, nil
		}
		return Result{}, err
	}
	if vm.Protected || vm.Locked || vm.Status != "stopped" || vm.ConfigDigest != proof.ExpectedConfigDigest {
		return Result{}, fmt.Errorf("%w: VM is protected, locked, running, or drifted before destroy", ErrConflict)
	}
	if err := checkIdleProofStillFresh(proof.IdleProof, time.Now()); err != nil {
		return Result{}, err
	}
	res, err := c.mutateAndVerify(opCtx, action, http.MethodDelete, vmPath(c.node, vmid)+"?purge=0&destroy-unreferenced-disks=0", nil, identity, vmid, "destroy")
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			c.clearLocalVM(vmid)
			return Result{AlreadySatisfied: true}, nil
		}
		return Result{}, err
	}
	c.clearLocalVM(vmid)
	return res, nil
}

// Reconcile observes a previously issued operation without issuing it again.
func (c *Client) Reconcile(ctx context.Context, operationID string, identity Identity, kind, upid string) (Result, error) {
	vmid, err := c.validateIdentity(identity)
	if err != nil {
		return Result{}, err
	}
	if !idPattern.MatchString(operationID) || (kind != "clone" && kind != "start" && kind != "stop" && kind != "destroy") {
		return Result{}, ErrInvalid
	}
	opCtx, cancel := context.WithTimeout(ctx, c.operationTimeout)
	defer cancel()
	if upid == "" {
		if kind == "clone" && operationID == identity.CreationOperationID {
			vm, err := c.Get(opCtx, identity)
			if err == nil && !vm.Locked {
				return Result{VM: &vm, AlreadySatisfied: true}, nil
			}
			if err != nil && !errors.Is(err, ErrNotFound) {
				return Result{}, err
			}
		}
		return Result{}, &UnknownOutcomeError{OperationID: operationID, Cause: errors.New("no durable Proxmox task ID")}
	}
	if _, err := parseTaskID(upid, c.node, kind); err != nil {
		return Result{}, err
	}
	if err := c.waitTask(opCtx, upid, vmid, kind); err != nil {
		return Result{}, &UnknownOutcomeError{OperationID: operationID, ProviderTaskID: upid, Cause: err}
	}
	res, err := c.verifyAfterTask(opCtx, operationID, upid, identity, vmid, kind)
	if err == nil && kind == "destroy" {
		c.clearLocalVM(vmid)
	}
	return res, err
}

func (c *Client) mutateAndVerify(ctx context.Context, action Action, method, path string, form url.Values, identity Identity, vmid int, kind string) (Result, error) {
	var upid string
	status, err := c.request(ctx, method, path, form, &upid)
	if err != nil {
		if status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound {
			return Result{}, err
		}
		return Result{}, &UnknownOutcomeError{OperationID: action.ID, Cause: err}
	}
	if _, taskErr := parseTaskID(upid, c.node, kind); taskErr != nil {
		return Result{}, &UnknownOutcomeError{OperationID: action.ID, Cause: fmt.Errorf("%w: %v", ErrProtocol, taskErr)}
	}
	if err := c.waitTask(ctx, upid, vmid, kind); err != nil {
		return Result{}, &UnknownOutcomeError{OperationID: action.ID, ProviderTaskID: upid, Cause: err}
	}
	return c.verifyAfterTask(ctx, action.ID, upid, identity, vmid, kind)
}

func (c *Client) verifyAfterTask(ctx context.Context, operationID, upid string, identity Identity, vmid int, kind string) (Result, error) {
	if kind == "destroy" {
		resources, err := c.resources(ctx)
		if err != nil {
			return Result{}, &UnknownOutcomeError{OperationID: operationID, ProviderTaskID: upid, Cause: err}
		}
		if _, exists := resources[vmid]; exists {
			return Result{}, &UnknownOutcomeError{OperationID: operationID, ProviderTaskID: upid, Cause: ErrConflict}
		}
		return Result{ProviderTaskID: upid}, nil
	}
	vm, err := c.Get(ctx, identity)
	if err != nil {
		return Result{}, &UnknownOutcomeError{OperationID: operationID, ProviderTaskID: upid, Cause: err}
	}
	if (kind == "start" && vm.Status != "running") || (kind == "stop" && vm.Status != "stopped") || (kind == "clone" && vm.Status != "stopped") {
		return Result{}, &UnknownOutcomeError{OperationID: operationID, ProviderTaskID: upid, Cause: ErrConflict}
	}
	return Result{VM: &vm, ProviderTaskID: upid}, nil
}

func (c *Client) waitTask(ctx context.Context, upid string, vmid int, kind string) error {
	path := "/nodes/" + c.node + "/tasks/" + upid + "/status"
	wantType := taskTypeFor(kind)
	for {
		var task struct {
			UPID       string `json:"upid"`
			Node       string `json:"node"`
			ID         string `json:"id"`
			Type       string `json:"type"`
			Status     string `json:"status"`
			ExitStatus string `json:"exitstatus"`
		}
		if _, err := c.request(ctx, http.MethodGet, path, nil, &task); err != nil {
			return err
		}
		if task.UPID != upid || task.Node != c.node || task.ID != strconv.Itoa(vmid) || task.Type != wantType {
			return ErrProtocol
		}
		if task.Status == "stopped" {
			if task.ExitStatus == "OK" {
				return nil
			}
			return fmt.Errorf("%w: Proxmox task did not finish OK", ErrConflict)
		}
		if task.Status != "running" {
			return ErrProtocol
		}
		timer := time.NewTimer(c.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
