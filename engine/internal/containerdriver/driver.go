// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package containerdriver provides a built-in local container labsupply.Driver
// backed by Podman or Docker CLI executables, allowing standalone ra8-ci
// controllers to provision ephemeral runner containers without an external
// infrastructure provider binary.
package containerdriver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

const providerName = "container"

func init() {
	labsupply.Register(providerName, driver{})
}

// config is the provider_config schema for the built-in "container" driver.
type config struct {
	Runtime      string            `json:"runtime"`
	Image        string            `json:"image"`
	Location     string            `json:"location,omitempty"`
	Scope        string            `json:"scope,omitempty"`
	Storage      string            `json:"storage,omitempty"`
	Network      string            `json:"network,omitempty"`
	TemplateName string            `json:"template_name,omitempty"`
	AllowedSlots []string          `json:"allowed_slots"`
	NamePrefix   string            `json:"name_prefix,omitempty"`
	UserName     string            `json:"user_name,omitempty"`
	CPUs         int               `json:"cpus,omitempty"`
	MemoryMB     int               `json:"memory_mb,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
}

// commandRunner runs a container CLI command and captures stdout, stderr, and exit code.
type commandRunner func(ctx context.Context, binary string, args ...string) (stdout, stderr string, exitCode int, err error)

// driver implements labsupply.Driver for local Podman or Docker containers.
type driver struct {
	LookPath func(file string) (string, error)
	RunCmd   commandRunner
}

func (d driver) lookPath() func(string) (string, error) {
	if d.LookPath != nil {
		return d.LookPath
	}
	return exec.LookPath
}

func (d driver) runCmd() commandRunner {
	if d.RunCmd != nil {
		return d.RunCmd
	}
	return defaultCommandRunner
}

const maxContainerCmdOutputBytes = 4 << 20

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	remaining := l.max - l.buf.Len()
	if remaining > 0 {
		if len(p) <= remaining {
			_, _ = l.buf.Write(p)
		} else {
			_, _ = l.buf.Write(p[:remaining])
		}
	}
	// Always report full write so child process does not block on SIGPIPE/EPIPE
	// while keeping captured memory strictly bounded.
	return len(p), nil
}

func defaultCommandRunner(ctx context.Context, binary string, args ...string) (string, string, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	outBuf := &limitedBuffer{max: maxContainerCmdOutputBytes}
	errBuf := &limitedBuffer{max: maxContainerCmdOutputBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return outBuf.buf.String(), errBuf.buf.String(), exitCode, err
}

// ResolveConfig validates container provider_config JSON and derives a ResolvedTopology.
func (d driver) ResolveConfig(raw json.RawMessage) (labsupply.ResolvedTopology, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg config
	if err := dec.Decode(&cfg); err != nil {
		return labsupply.ResolvedTopology{}, fmt.Errorf("container provider_config: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return labsupply.ResolvedTopology{}, fmt.Errorf("container provider_config trailing data: %w", err)
	}
	cfg.Runtime = strings.TrimSpace(cfg.Runtime)
	if cfg.Runtime != "podman" && cfg.Runtime != "docker" {
		return labsupply.ResolvedTopology{}, fmt.Errorf("container runtime %q must be podman or docker", cfg.Runtime)
	}
	cfg.Image = strings.TrimSpace(cfg.Image)
	if !scaleset.ValidInstanceID(cfg.Image) {
		return labsupply.ResolvedTopology{}, fmt.Errorf("container image %q is empty or contains invalid characters", cfg.Image)
	}
	if cfg.Location == "" {
		cfg.Location = "local"
	}
	if cfg.Scope == "" {
		cfg.Scope = "container"
	}
	if cfg.Storage == "" {
		cfg.Storage = "local"
	}
	if cfg.Network == "" {
		cfg.Network = "none"
	}
	if cfg.TemplateName == "" {
		cfg.TemplateName = sanitizeVMName(cfg.Image)
	}
	if cfg.NamePrefix == "" {
		cfg.NamePrefix = "ra8-ci-"
	}
	if cfg.UserName == "" {
		cfg.UserName = "runner"
	}
	if cfg.CPUs == 0 {
		cfg.CPUs = 2
	}
	if cfg.MemoryMB == 0 {
		cfg.MemoryMB = 2048
	}
	if !scaleset.ValidResourcePart(cfg.Location) || !scaleset.ValidResourcePart(cfg.Scope) ||
		!scaleset.ValidResourcePart(cfg.Storage) || !scaleset.ValidResourcePart(cfg.Network) {
		return labsupply.ResolvedTopology{}, errors.New("container provider_config contains invalid location/scope/storage/network")
	}
	if !scaleset.ValidVMName(cfg.TemplateName) {
		return labsupply.ResolvedTopology{}, fmt.Errorf("container template_name %q is invalid", cfg.TemplateName)
	}
	if !scaleset.ValidUserName(cfg.UserName) {
		return labsupply.ResolvedTopology{}, fmt.Errorf("container user_name %q is invalid", cfg.UserName)
	}
	if cfg.CPUs <= 0 || cfg.MemoryMB <= 0 {
		return labsupply.ResolvedTopology{}, errors.New("container cpus and memory_mb must be positive")
	}
	if len(cfg.AllowedSlots) == 0 {
		return labsupply.ResolvedTopology{}, errors.New("container allowed_slots must name at least one slot")
	}
	seen := make(map[string]bool, len(cfg.AllowedSlots))
	profiles := make(map[string]labsupply.RunnerProfile, len(cfg.AllowedSlots))
	for _, slot := range cfg.AllowedSlots {
		if !scaleset.ValidInstanceID(slot) || slot == cfg.Image {
			return labsupply.ResolvedTopology{}, fmt.Errorf("container slot %q is invalid or conflicts with image", slot)
		}
		if seen[slot] {
			return labsupply.ResolvedTopology{}, fmt.Errorf("duplicate container slot %q", slot)
		}
		seen[slot] = true
		name := sanitizeVMName(cfg.NamePrefix + slot)
		if !scaleset.ValidVMName(name) {
			return labsupply.ResolvedTopology{}, fmt.Errorf("derived container name %q for slot %q is invalid", name, slot)
		}
		profiles[slot] = labsupply.RunnerProfile{
			InstanceID: slot,
			GuestOS:    "linux",
			Name:       name,
			RunnerName: name,
			UserName:   cfg.UserName,
			Cores:      cfg.CPUs,
			MemoryMB:   cfg.MemoryMB,
			Labels:     copyLabels(cfg.Labels),
		}
	}
	return labsupply.ResolvedTopology{
		Provider:       providerName,
		GuestOS:        "linux",
		Location:       cfg.Location,
		Scope:          cfg.Scope,
		Storage:        cfg.Storage,
		Network:        cfg.Network,
		TemplateID:     cfg.Image,
		TemplateName:   cfg.TemplateName,
		InstanceIDs:    append([]string(nil), cfg.AllowedSlots...),
		Profiles:       profiles,
		Labels:         copyLabels(cfg.Labels),
		ProviderParsed: cfg,
	}, nil
}

// Gather checks that the configured container CLI executable is present on PATH.
func (d driver) Gather(_ context.Context, _ labsupply.GatherInput, topology labsupply.ResolvedTopology) (labsupply.Runtime, func(), error) {
	cfg, ok := topology.ProviderParsed.(config)
	if !ok {
		return labsupply.Runtime{}, nil, errors.New("container Gather requires ResolvedTopology from containerdriver")
	}
	binary, err := d.lookPath()(cfg.Runtime)
	if err != nil {
		return labsupply.Runtime{}, nil, fmt.Errorf("container runtime %q not found on PATH: %w", cfg.Runtime, err)
	}
	allowed := make(map[string]bool, len(topology.InstanceIDs))
	for _, id := range topology.InstanceIDs {
		allowed[id] = true
	}
	return labsupply.Runtime{
		Endpoint: binary,
		InstanceAllowed: func(id string) bool {
			return allowed[id]
		},
	}, func() {}, nil
}

// NewController constructs a scaleset.Controller backed by Podman or Docker.
func (d driver) NewController(_ context.Context, rt labsupply.Runtime, topology labsupply.ResolvedTopology) (scaleset.Controller, error) {
	cfg, ok := topology.ProviderParsed.(config)
	if !ok {
		return nil, errors.New("container NewController requires ResolvedTopology from containerdriver")
	}
	binary := rt.Endpoint
	if binary == "" {
		binary = cfg.Runtime
	}
	return &controller{
		binary:   binary,
		cfg:      cfg,
		topology: topology,
		run:      d.runCmd(),
	}, nil
}

// controller drives ephemeral container runner instances behind scaleset.Controller.
type controller struct {
	binary   string
	cfg      config
	topology labsupply.ResolvedTopology
	run      commandRunner
}

type inspectRecord struct {
	Name   string `json:"Name"`
	Config struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	State struct {
		Status  string `json:"Status"`
		Running bool   `json:"Running"`
	} `json:"State"`
}

func (c *controller) containerName(id scaleset.Identity) (string, error) {
	if profile, ok := c.topology.Profiles[id.InstanceID]; ok && profile.Name != "" {
		return profile.Name, nil
	}
	if scaleset.ValidVMName(id.Name) {
		return id.Name, nil
	}
	return "", fmt.Errorf("%w: unknown container slot %q", scaleset.ErrInvalid, id.InstanceID)
}

func (c *controller) GetTemplate(ctx context.Context, templateID string) (scaleset.Template, error) {
	if c == nil || c.run == nil {
		return scaleset.Template{}, fmt.Errorf("%w: unconfigured container controller", scaleset.ErrInvalid)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	image := templateID
	if image == "" {
		image = c.cfg.Image
	}
	if image != c.cfg.Image {
		return scaleset.Template{}, fmt.Errorf("%w: template %q does not match configured image %q", scaleset.ErrNotFound, templateID, c.cfg.Image)
	}
	stdout, stderr, code, err := c.run(ctx, c.binary, "image", "inspect", "--format", "{{.Id}}", image)
	if err != nil || code != 0 {
		return scaleset.Template{}, fmt.Errorf("%w: image %q inspect failed (%d): %s", scaleset.ErrNotFound, image, code, strings.TrimSpace(stderr))
	}
	imgID := strings.TrimSpace(stdout)
	sum := sha256.Sum256([]byte(imgID))
	return scaleset.Template{
		ID:           image,
		Location:     c.cfg.Location,
		Scope:        c.cfg.Scope,
		Name:         c.cfg.TemplateName,
		Status:       "stopped",
		Template:     true,
		ConfigDigest: hex.EncodeToString(sum[:]),
	}, nil
}

func (c *controller) OccupiedInstances(ctx context.Context) ([]string, error) {
	if c == nil || c.run == nil {
		return nil, fmt.Errorf("%w: unconfigured container controller", scaleset.ErrInvalid)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	stdout, stderr, code, err := c.run(
		ctx,
		c.binary,
		"ps", "-a",
		"--filter", "label=ra8-ci.managed_by=containerdriver",
		"--format", `{{.Label "ra8-ci.instance"}}`,
	)
	if err != nil || code != 0 {
		return nil, fmt.Errorf("%w: list containers failed (%d): %s", scaleset.ErrUnavailable, code, strings.TrimSpace(stderr))
	}
	var occupied []string
	for _, line := range strings.Split(stdout, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			occupied = append(occupied, trimmed)
		}
	}
	return occupied, nil
}

func (c *controller) NetworkPresent(ctx context.Context, name string) (bool, error) {
	if name == "" {
		name = c.cfg.Network
	}
	switch name {
	case "none", "host", "bridge", "default":
		return true, nil
	}
	_, stderr, code, err := c.run(ctx, c.binary, "network", "inspect", name)
	if err != nil || code != 0 {
		if strings.Contains(strings.ToLower(stderr), "no such") || strings.Contains(strings.ToLower(stderr), "not found") || code != 0 {
			return false, nil
		}
		return false, fmt.Errorf("%w: %v", scaleset.ErrUnavailable, err)
	}
	return true, nil
}

func (c *controller) ClearInheritedProtection(context.Context, scaleset.Identity) error {
	return nil
}

func (c *controller) Get(ctx context.Context, id scaleset.Identity) (scaleset.VM, error) {
	if c == nil || c.run == nil {
		return scaleset.VM{}, fmt.Errorf("%w: unconfigured container controller", scaleset.ErrInvalid)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	name, err := c.containerName(id)
	if err != nil {
		return scaleset.VM{}, err
	}
	stdout, stderr, code, runErr := c.run(ctx, c.binary, "inspect", name)
	if runErr != nil || code != 0 {
		return scaleset.VM{}, fmt.Errorf("%w: container %q absent (%d): %s", scaleset.ErrNotFound, name, code, strings.TrimSpace(stderr))
	}
	var records []inspectRecord
	if err := json.Unmarshal([]byte(stdout), &records); err != nil || len(records) == 0 {
		return scaleset.VM{}, fmt.Errorf("%w: parse container inspect for %q", scaleset.ErrProtocol, name)
	}
	rec := records[0]
	status := strings.ToLower(strings.TrimSpace(rec.State.Status))
	if status == "" {
		if rec.State.Running {
			status = "running"
		} else {
			status = "stopped"
		}
	}
	if status == "exited" || status == "created" {
		status = "stopped"
	}
	labels := copyLabels(rec.Config.Labels)
	return scaleset.VM{
		Identity: scaleset.Identity{
			InstanceID:          firstNonEmpty(labels["ra8-ci.instance"], id.InstanceID),
			Location:            c.cfg.Location,
			Scope:               c.cfg.Scope,
			Storage:             c.cfg.Storage,
			Name:                name,
			Labels:              labels,
			ReservationID:       labels["ra8-ci.reservation"],
			CreationOperationID: labels["ra8-ci.operation"],
			RunID:               labels["ra8-ci.run"],
		},
		Status:       status,
		ConfigDigest: labels["ra8-ci.config_digest"],
	}, nil
}

func (c *controller) Clone(ctx context.Context, _ scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	if c == nil || c.run == nil {
		return scaleset.Result{}, fmt.Errorf("%w: unconfigured container controller", scaleset.ErrInvalid)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	name, err := c.containerName(spec.Target)
	if err != nil {
		return scaleset.Result{}, err
	}
	if existing, getErr := c.Get(ctx, spec.Target); getErr == nil {
		if existing.Identity.CreationOperationID == spec.Target.CreationOperationID &&
			existing.Identity.ReservationID == spec.Target.ReservationID {
			return scaleset.Result{VM: &existing, AlreadySatisfied: true}, nil
		}
		return scaleset.Result{}, fmt.Errorf("%w: container %q already owned by reservation %q", scaleset.ErrConflict, name, existing.Identity.ReservationID)
	}
	image := c.cfg.Image
	if spec.TemplateID != "" {
		image = spec.TemplateID
	}
	sum := sha256.Sum256([]byte(name + ":" + image + ":" + spec.Target.CreationOperationID))
	digest := hex.EncodeToString(sum[:])

	args := []string{
		"create",
		"--name", name,
		"--network", c.cfg.Network,
		"--cpus", strconv.Itoa(c.cfg.CPUs),
		"--memory", fmt.Sprintf("%dm", c.cfg.MemoryMB),
		"--label", "ra8-ci.managed_by=containerdriver",
		"--label", "ra8-ci.instance=" + spec.Target.InstanceID,
		"--label", "ra8-ci.reservation=" + spec.Target.ReservationID,
		"--label", "ra8-ci.operation=" + spec.Target.CreationOperationID,
		"--label", "ra8-ci.run=" + spec.Target.RunID,
		"--label", "ra8-ci.config_digest=" + digest,
	}
	for k, v := range c.cfg.Labels {
		args = append(args, "--label", k+"="+v)
	}
	args = append(args, image, "sleep", "infinity")

	_, stderr, code, runErr := c.run(ctx, c.binary, args...)
	if runErr != nil || code != 0 {
		return scaleset.Result{}, fmt.Errorf("%w: create container %q failed (%d): %s", scaleset.ErrUnavailable, name, code, strings.TrimSpace(stderr))
	}
	vm, getErr := c.Get(ctx, spec.Target)
	if getErr != nil {
		return scaleset.Result{}, getErr
	}
	return scaleset.Result{VM: &vm, ProviderTaskID: name}, nil
}

func (c *controller) Start(ctx context.Context, _ scaleset.Action, id scaleset.Identity) (scaleset.Result, error) {
	if c == nil || c.run == nil {
		return scaleset.Result{}, fmt.Errorf("%w: unconfigured container controller", scaleset.ErrInvalid)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	existing, err := c.Get(ctx, id)
	if err != nil {
		return scaleset.Result{}, err
	}
	if existing.Status == "running" {
		return scaleset.Result{VM: &existing, AlreadySatisfied: true}, nil
	}
	_, stderr, code, runErr := c.run(ctx, c.binary, "start", existing.Identity.Name)
	if runErr != nil || code != 0 {
		return scaleset.Result{}, fmt.Errorf("%w: start container %q failed (%d): %s", scaleset.ErrUnavailable, existing.Identity.Name, code, strings.TrimSpace(stderr))
	}
	vm, err := c.Get(ctx, id)
	if err != nil {
		return scaleset.Result{}, err
	}
	return scaleset.Result{VM: &vm, ProviderTaskID: existing.Identity.Name}, nil
}

func (c *controller) Stop(ctx context.Context, _ scaleset.Action, id scaleset.Identity, proof scaleset.IdleProof) (scaleset.Result, error) {
	if c == nil || c.run == nil {
		return scaleset.Result{}, fmt.Errorf("%w: unconfigured container controller", scaleset.ErrInvalid)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !proof.Drained || !proof.NoActiveJob {
		return scaleset.Result{}, fmt.Errorf("%w: idle proof must confirm drained runner with no active job", scaleset.ErrDenied)
	}
	existing, err := c.Get(ctx, id)
	if err != nil {
		return scaleset.Result{}, err
	}
	if existing.Status == "stopped" {
		return scaleset.Result{VM: &existing, AlreadySatisfied: true}, nil
	}
	_, stderr, code, runErr := c.run(ctx, c.binary, "stop", "-t", "5", existing.Identity.Name)
	if runErr != nil || code != 0 {
		return scaleset.Result{}, fmt.Errorf("%w: stop container %q failed (%d): %s", scaleset.ErrUnavailable, existing.Identity.Name, code, strings.TrimSpace(stderr))
	}
	vm, err := c.Get(ctx, id)
	if err != nil {
		return scaleset.Result{}, err
	}
	return scaleset.Result{VM: &vm, ProviderTaskID: existing.Identity.Name}, nil
}

func (c *controller) Destroy(ctx context.Context, _ scaleset.Action, id scaleset.Identity, proof scaleset.DestroyProof) (scaleset.Result, error) {
	if c == nil || c.run == nil {
		return scaleset.Result{}, fmt.Errorf("%w: unconfigured container controller", scaleset.ErrInvalid)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !proof.RunnerDeregistered || !proof.StateReconciled {
		return scaleset.Result{}, fmt.Errorf("%w: destroy requires deregistered runner and reconciled state", scaleset.ErrDenied)
	}
	existing, err := c.Get(ctx, id)
	if err != nil {
		if errors.Is(err, scaleset.ErrNotFound) {
			return scaleset.Result{AlreadySatisfied: true}, nil
		}
		return scaleset.Result{}, err
	}
	_, stderr, code, runErr := c.run(ctx, c.binary, "rm", "-f", existing.Identity.Name)
	if runErr != nil || code != 0 {
		return scaleset.Result{}, fmt.Errorf("%w: remove container %q failed (%d): %s", scaleset.ErrUnavailable, existing.Identity.Name, code, strings.TrimSpace(stderr))
	}
	return scaleset.Result{ProviderTaskID: existing.Identity.Name}, nil
}

func (c *controller) Reconcile(ctx context.Context, _ string, id scaleset.Identity, desiredStatus, _ string) (scaleset.Result, error) {
	if c == nil || c.run == nil {
		return scaleset.Result{}, fmt.Errorf("%w: unconfigured container controller", scaleset.ErrInvalid)
	}
	existing, err := c.Get(ctx, id)
	if err != nil {
		return scaleset.Result{}, err
	}
	return scaleset.Result{
		VM:               &existing,
		AlreadySatisfied: desiredStatus == "" || existing.Status == desiredStatus,
	}, nil
}

func sanitizeVMName(raw string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(raw) {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if isAlnum {
			b.WriteRune(r)
			prevDash = false
			continue
		}
		if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		s = "container-runner"
	}
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	return s
}

func copyLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
