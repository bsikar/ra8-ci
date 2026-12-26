// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

// Driver implements ra8-ci/labsupply.Driver for config-driven Proxmox VE
// ephemeral runners.
type Driver struct{}

var _ labsupply.Driver = Driver{}

func init() {
	labsupply.Register("proxmox", Driver{})
}

// ResolveConfig decodes and strictly validates the Proxmox provider_config JSON.
func (Driver) ResolveConfig(raw json.RawMessage) (labsupply.ResolvedTopology, error) {
	return resolveProviderTopology(raw)
}

// Gather starts the Proxmox API loopback proxy, fetches credentials through
// OpenBao, and wires the driver's SSH/Terraform/network callbacks.
func (Driver) Gather(ctx context.Context, in labsupply.GatherInput, topology labsupply.ResolvedTopology) (labsupply.Runtime, func(), error) {
	return gatherProxmoxRuntime(ctx, in, topology)
}

type proxmoxRuntimeState struct {
	mu     sync.RWMutex
	client *Client
}

func (s *proxmoxRuntimeState) setClient(c *Client) {
	s.mu.Lock()
	s.client = c
	s.mu.Unlock()
}

func (s *proxmoxRuntimeState) getClient() *Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.client
}

// NewController constructs a validated Proxmox Client from the gathered runtime
// and resolved topology.
func (Driver) NewController(_ context.Context, rt labsupply.Runtime, topology labsupply.ResolvedTopology) (scaleset.Controller, error) {
	pcfg, ok := topology.ProviderParsed.(*ProviderConfig)
	if !ok || pcfg == nil {
		return nil, fmt.Errorf("%w: proxmox driver requires parsed ProviderConfig", ErrInvalid)
	}
	client, err := New(Config{
		Endpoint:         rt.Endpoint,
		CAFile:           rt.CAFile,
		TokenFile:        rt.TokenFile,
		Node:             pcfg.Node,
		Pool:             pcfg.Pool,
		Storage:          pcfg.Storage,
		VMNamePrefix:     pcfg.VMNamePrefix,
		AllowedVMIDs:     append([]int(nil), pcfg.AllowedVMIDs...),
		TemplateVMIDs:    []int{pcfg.TemplateVMID},
		Bridges:          []string{pcfg.Bridge},
		OperationTimeout: rt.OperationTimeout,
		MaxConcurrentVMs: pcfg.MaxConcurrentVMs,
		MaxTotalVCPUs:    pcfg.MaxTotalVCPUs,
		MaxTotalMemoryMB: pcfg.MaxTotalMemoryMB,
		DefaultCores:     pcfg.Cores,
		DefaultMemoryMB:  pcfg.MemoryMB,
	})
	if err != nil {
		return nil, err
	}
	if state, ok := rt.ProviderRuntime.(*proxmoxRuntimeState); ok && state != nil {
		state.setClient(client)
	}
	return client, nil
}

func prepareProxmoxGuestSSH(repositoryRoot string) func(context.Context, string, labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
	return prepareProxmoxGuestSSHWithNetwork(repositoryRoot, "", "")
}

func prepareProxmoxGuestSSHWithNetwork(repositoryRoot, subnet, gateway string) func(context.Context, string, labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
	proxyPath := filepath.Join(repositoryRoot, "scripts", "dev", "ssh_loopback_proxy.py")
	netEnv := labNetworkEnv(subnet, gateway)
	return func(_ context.Context, instanceID string, profile labsupply.RunnerProfile) (labsupply.GuestSSHTarget, error) {
		vmid, err := parseVMID(instanceID)
		if err != nil {
			return labsupply.GuestSSHTarget{}, err
		}
		port, err := reserveLoopbackPort()
		if err != nil {
			return labsupply.GuestSSHTarget{}, err
		}
		args := []string{proxyPath, "--port", strconv.Itoa(port)}
		if normalizeGuestOS(profile.GuestOS) == "windows" {
			args = append(args, "--target", "guest_windows")
		} else {
			args = append(args, "--target", "guest", "--vmid", strconv.Itoa(vmid))
		}
		cmd := exec.Command("python3", args...)
		if len(netEnv) > 0 {
			cmd.Env = mergeEnvOverrides(os.Environ(), netEnv)
		}
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		if err := cmd.Start(); err != nil {
			return labsupply.GuestSSHTarget{}, fmt.Errorf("start guest SSH loopback proxy: %w", err)
		}
		closeFn := func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}
		return labsupply.GuestSSHTarget{
			Host:  "127.0.0.1",
			Port:  port,
			User:  profile.UserName,
			Close: closeFn,
		}, nil
	}
}

func buildProxmoxTerraformVariables(in labsupply.TerraformVariablesInput) (map[string]any, error) {
	vmid, err := parseVMID(in.InstanceID)
	if err != nil {
		return nil, err
	}
	tplVMID, err := parseVMID(in.TemplateID)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"runner_enabled":        true,
		in.EndpointVariableName: in.ProviderEndpoint,
		"openbao_address":       in.OpenBaoAddress,
		"openbao_kv_mount":      in.OpenBaoKVMount,
		"openbao_secret_path":   in.OpenBaoSecretPath,
		"runner": map[string]any{
			"guest_os":              normalizeGuestOS(in.Profile.GuestOS),
			"reservation_id":        in.ReservationID,
			"creation_operation_id": in.CreationOperationID,
			"run_id":                in.RunID,
			"vm_id":                 vmid,
			"template_vm_id":        tplVMID,
			"template_name":         in.TemplateName,
			"node_name":             in.Location,
			"pool_id":               in.Scope,
			"datastore_id":          in.Storage,
			"bridge":                in.Network,
			"cores":                 in.Profile.Cores,
			"memory_mb":             in.Profile.MemoryMB,
			"ipv4_address":          in.Profile.IPv4Address,
			"ipv4_gateway":          in.Profile.IPv4Gateway,
			"ssh_public_keys":       []string{in.SSHPublicKey},
			"user_name":             in.Profile.UserName,
			"started":               in.Started,
			"network_enabled":       in.NetworkEnabled,
		},
	}, nil
}

func verifyProxmoxTerraformStateResource(attributes map[string]json.RawMessage, in labsupply.TerraformStateVerifyInput) error {
	expectedVMID, err := parseVMID(in.InstanceID)
	if err != nil {
		return err
	}
	var vmid int
	var name, description string
	vmRaw := attributes["vm_id"]
	if len(vmRaw) == 0 {
		vmRaw = attributes["vmid"]
	}
	wantDesc := fmt.Sprintf("RA8_CI_RESERVATION=%s;RA8_CI_OPERATION=%s;RA8_LAB_RUN=%s",
		in.ReservationID, in.CreationOperationID, in.RunID)
	if json.Unmarshal(vmRaw, &vmid) != nil ||
		json.Unmarshal(attributes["name"], &name) != nil ||
		json.Unmarshal(attributes["description"], &description) != nil ||
		vmid != expectedVMID || name != in.Name || description != wantDesc {
		return errors.New("Terraform state runner identity differs from reservation")
	}
	return nil
}
