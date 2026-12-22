// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package provision contains the trusted Terraform/Ansible boundary used by
// the control plane. It never accepts backend configuration from a job.
package provision

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/privatefile"
)

const (
	maxTerraformBinaryBytes = 256 << 20
	maxTerraformStateBytes  = 16 << 20
	maxTerraformPlanBytes   = 64 << 20
	maxTerraformOutputBytes = 64 << 10
)

var terraformVersionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var terraformSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// TerraformConfig fixes the executable, module, provider lock, remote backend,
// and private runtime workspace. None of these fields may come from a job.
type TerraformConfig struct {
	BinaryPath           string
	BinarySHA256         string
	Version              string
	CommandWrapper       string
	WrapperHome          string
	EnvironmentDirectory string
	StateDirectory       string
	PluginCacheDirectory string
	OperationTimeout     time.Duration
	Backend              HTTPBackendConfig
	AppRole              AppRoleConfig
	// ProviderCAFile is the cluster CA bundle the Go client already
	// pins. On a Linux controller, every tofu command except init gets it
	// as SSL_CERT_FILE, because the OpenTofu provider has no CA option and
	// otherwise trusts only system roots. Empty leaves the child's trust
	// store alone.
	ProviderCAFile string

	// DiagnosticDirectory is empty in production, where OpenTofu's bounded
	// stderr is classified in memory, immediately zeroized, and never logged
	// or included in returned errors. An operator-run acceptance test may set
	// it to an existing owner-only (0700) absolute directory outside the
	// source environment; a failed command then saves its bounded stderr there
	// in a 0600 file and the error names that file, never its contents.
	DiagnosticDirectory string
}

// TerraformRuntime verifies the pinned executable before allowing a session.
type TerraformRuntime struct {
	config TerraformConfig
	initMu sync.Mutex
}

func (runtime *TerraformRuntime) runnerConfig() TerraformConfig {
	if runtime == nil {
		return TerraformConfig{}
	}
	return runtime.config
}

// TerraformSession carries one reservation-scoped backend and Vault token.
type TerraformSession struct {
	runtime       *TerraformRuntime
	reservationID string
	workspace     string
	environment   []string
}

// openTerraformRuntime validates the immutable Terraform executable and its
// exact version. It performs no provider or infrastructure operation.
func openTerraformRuntime(ctx context.Context, config TerraformConfig) (*TerraformRuntime, error) {
	if ctx == nil || !filepath.IsAbs(config.BinaryPath) ||
		!terraformSHA256Pattern.MatchString(config.BinarySHA256) ||
		!terraformVersionPattern.MatchString(config.Version) ||
		!filepath.IsAbs(config.EnvironmentDirectory) || !filepath.IsAbs(config.StateDirectory) ||
		!filepath.IsAbs(config.PluginCacheDirectory) {
		return nil, errors.New("invalid pinned Terraform runtime configuration")
	}
	if config.CommandWrapper != "" {
		wrapperInfo, wrapperErr := os.Stat(config.CommandWrapper)
		// The wrapper reads its credentials from the Keychain on macOS and
		// from an owner-only file on Linux; no other controller OS has a source.
		if (goruntime.GOOS != "darwin" && goruntime.GOOS != "linux") ||
			filepath.Base(config.BinaryPath) != "tofu" ||
			wrapperErr != nil || !filepath.IsAbs(config.CommandWrapper) || !wrapperInfo.Mode().IsRegular() ||
			wrapperInfo.Mode().Perm()&0o111 == 0 || !filepath.IsAbs(config.WrapperHome) ||
			filepath.Base(config.EnvironmentDirectory) != "ra8ci-runner" {
			return nil, errors.New("invalid OpenBao wrapper configuration for runner lifecycle")
		}
	}
	timeout := config.OperationTimeout
	if timeout == 0 {
		timeout = 20 * time.Minute
	}
	if timeout < time.Second || timeout > 30*time.Minute {
		return nil, errors.New("Terraform operation timeout is outside bounded policy")
	}
	config.OperationTimeout = timeout
	if config.ProviderCAFile != "" {
		if err := checkProviderCAFile(config.ProviderCAFile, time.Now()); err != nil {
			return nil, fmt.Errorf("invalid provider CA for the OpenTofu runtime: %w", err)
		}
	}
	binaryDigest, err := fileSHA256(config.BinaryPath, maxTerraformBinaryBytes)
	if err != nil || binaryDigest != config.BinarySHA256 {
		return nil, errors.New("Terraform executable digest differs from pinned configuration")
	}
	info, err := os.Stat(config.EnvironmentDirectory)
	if err != nil || !info.IsDir() {
		return nil, errors.New("Terraform environment directory is unavailable")
	}
	if filepath.Clean(config.EnvironmentDirectory) == filepath.Clean(config.StateDirectory) ||
		pathInside(config.EnvironmentDirectory, config.StateDirectory) {
		return nil, errors.New("Terraform runtime state must be outside the source environment")
	}
	if err := validTerraformDiagnosticDirectory(config); err != nil {
		return nil, err
	}
	if err := probePinnedTerraformVersion(ctx, config); err != nil {
		return nil, err
	}
	return &TerraformRuntime{config: config}, nil
}

func probePinnedTerraformVersion(ctx context.Context, config TerraformConfig) error {
	versionCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	command := exec.CommandContext(versionCtx, terraformCommandPath(config), "version", "-json")
	command.Dir = config.EnvironmentDirectory
	if config.CommandWrapper != "" {
		command.Env = wrapperEnvironment(config, nil)
	}
	output := &boundedTerraformBuffer{limit: maxTerraformOutputBytes}
	command.Stdout = output
	command.Stderr = io.Discard
	if err := command.Run(); err != nil {
		return errors.New("pinned Terraform version probe failed")
	}
	var version struct {
		// OpenTofu preserves this Terraform-compatible JSON field name.
		TerraformVersion string `json:"terraform_version"`
	}
	if err := json.Unmarshal(output.data, &version); err != nil || version.TerraformVersion != config.Version {
		return errors.New("Terraform version differs from pinned configuration")
	}
	clear(output.data)
	return nil
}

// WithSession creates a private reservation workspace, obtains a short-lived
// Vault token, and closes the token lifetime after the callback returns.
func (runtime *TerraformRuntime) WithSession(ctx context.Context, reservationID string, operation func(*TerraformSession) error) (result error) {
	if runtime == nil || ctx == nil || !store.ValidID(reservationID) || operation == nil {
		return errors.New("invalid Terraform session request")
	}
	root := runtime.config.StateDirectory
	if err := secureDirectory(root); err != nil {
		return fmt.Errorf("prepare Terraform state directory: %w", err)
	}
	workspace := filepath.Join(root, reservationID)
	if err := secureDirectory(workspace); err != nil {
		return fmt.Errorf("prepare reservation workspace: %w", err)
	}
	backend := runtime.config.Backend
	backend.ReservationID = reservationID
	backend.OperationTimeout = runtime.config.OperationTimeout
	backendEnvironment, err := httpBackendEnvironment(backend)
	if err != nil {
		return err
	}
	baseEnvironment := terraformBaseEnvironment(workspace)
	baseEnvironment = append(baseEnvironment,
		"TF_DATA_DIR="+filepath.Join(workspace, "tfdata"),
		"TF_PLUGIN_CACHE_DIR="+runtime.config.PluginCacheDirectory)
	var token *AppRoleToken
	var tokenEnvironment []string
	if runtime.config.CommandWrapper == "" {
		token, err = LoginAppRole(ctx, runtime.config.AppRole)
		if err != nil {
			if ctx.Err() == nil {
				return &TerraformError{
					Kind:     TerraformErrorAuth,
					Command:  "session",
					ExitCode: -1,
					Detail:   err.Error(),
					Err:      err,
				}
			}
			return err
		}
		defer func() {
			revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			revokeErr := token.Revoke(revokeCtx)
			cancel()
			token.Clear()
			result = errors.Join(result, revokeErr)
		}()
		if err := checkTokenLeaseCoversOperation(token, runtime.config.OperationTimeout, time.Now()); err != nil {
			return err
		}
		tokenEnvironment, err = token.TerraformEnvironment()
		if err != nil {
			return err
		}
	} else {
		baseEnvironment = wrapperEnvironment(runtime.config, baseEnvironment)
	}
	overlay := append(backendEnvironment, tokenEnvironment...)
	environment, err := overlayEnvironment(baseEnvironment, overlay)
	if err != nil {
		return err
	}
	if err := secureDirectory(filepath.Join(workspace, "tfdata")); err != nil {
		return fmt.Errorf("prepare Terraform data directory: %w", err)
	}
	if err := secureDirectory(runtime.config.PluginCacheDirectory); err != nil {
		return fmt.Errorf("prepare Terraform plugin cache: %w", err)
	}
	session := &TerraformSession{runtime: runtime, reservationID: reservationID,
		workspace: workspace, environment: environment}
	result = operation(session)
	session.environment = nil
	return result
}

const terraformInitMarkerName = ".ra8ci-init-sha256"

// Init initializes only the fixed environment using the committed provider
// lockfile. Backend settings arrive from the reservation-bound environment.
// Concurrent Init calls serialize on initMu to protect the shared plugin cache,
// and repeat calls on an already-initialized reservation workspace skip init.
func (session *TerraformSession) Init(ctx context.Context) error {
	if err := session.validate(ctx); err != nil {
		return err
	}
	session.runtime.initMu.Lock()
	defer session.runtime.initMu.Unlock()

	digest, canCache := session.initCacheDigest()
	tfDataDir := filepath.Join(session.workspace, "tfdata")
	markerPath := filepath.Join(tfDataDir, terraformInitMarkerName)
	if canCache && terraformWorkspaceInitialized(tfDataDir, markerPath, digest) {
		return nil
	}
	_ = os.Remove(markerPath)
	if err := session.run(ctx, nil, "init", "-input=false", "-lockfile=readonly", "-no-color"); err != nil {
		return err
	}
	if canCache && terraformDataDirPopulated(tfDataDir) {
		_ = writePrivateInitMarker(markerPath, digest)
	}
	return nil
}

func (session *TerraformSession) initCacheDigest() (string, bool) {
	cfg := session.runtime.config
	lockSHA, err := fileSHA256(filepath.Join(cfg.EnvironmentDirectory, ".terraform.lock.hcl"), 1<<20)
	if err != nil {
		return "", false
	}
	h := sha256.New()
	_, _ = io.WriteString(h, cfg.Version+"\n")
	_, _ = io.WriteString(h, filepath.Clean(cfg.EnvironmentDirectory)+"\n")
	_, _ = io.WriteString(h, lockSHA+"\n")
	_, _ = io.WriteString(h, session.reservationID+"\n")
	_, _ = io.WriteString(h, cfg.Backend.ServerURL+"\n")
	return hex.EncodeToString(h.Sum(nil)), true
}

func terraformDataDirPopulated(tfDataDir string) bool {
	providersInfo, err := os.Lstat(filepath.Join(tfDataDir, "providers"))
	if err != nil || !providersInfo.IsDir() || providersInfo.Mode()&os.ModeSymlink != 0 {
		return false
	}
	stateInfo, err := os.Lstat(filepath.Join(tfDataDir, "terraform.tfstate"))
	if err != nil || !stateInfo.Mode().IsRegular() || stateInfo.Mode()&os.ModeSymlink != 0 {
		return false
	}
	return true
}

func terraformWorkspaceInitialized(tfDataDir, markerPath, expectedDigest string) bool {
	if !terraformDataDirPopulated(tfDataDir) {
		return false
	}
	info, err := os.Lstat(markerPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 256 {
		return false
	}
	data, err := os.ReadFile(markerPath)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(data)) == expectedDigest
}

func writePrivateInitMarker(path, digest string) error {
	handle, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if err := privatefile.RestrictFile(handle); err != nil {
		_ = handle.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := io.WriteString(handle, digest+"\n"); err != nil {
		_ = handle.Close()
		_ = os.Remove(path)
		return err
	}
	if err := handle.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// Plan creates one immutable operation-specific saved plan from a private
// variable file. The caller must persist its digest and apply intent first.
func (session *TerraformSession) Plan(ctx context.Context, operationID, variableFile string, destroy bool) (string, string, error) {
	if err := session.validate(ctx); err != nil || !store.ValidID(operationID) {
		return "", "", errors.New("invalid Terraform plan request")
	}
	opDirectory := filepath.Join(session.workspace, operationID)
	if err := secureDirectory(opDirectory); err != nil {
		return "", "", fmt.Errorf("prepare Terraform operation directory: %w", err)
	}
	if err := requirePrivateFileInside(session.workspace, variableFile, 1<<20); err != nil {
		return "", "", fmt.Errorf("validate Terraform variable file: %w", err)
	}
	planFile := filepath.Join(opDirectory, "saved.tfplan")
	planHandle, err := os.OpenFile(planFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", "", errors.New("create private Terraform plan file")
	}
	if err := privatefile.RestrictFile(planHandle); err != nil {
		_ = planHandle.Close()
		_ = os.Remove(planFile)
		return "", "", errors.New("protect Terraform plan file")
	}
	if err := planHandle.Close(); err != nil {
		_ = os.Remove(planFile)
		return "", "", errors.New("close Terraform plan file")
	}
	args := []string{"plan", "-input=false", "-no-color", "-lock-timeout=30s",
		"-var-file=" + variableFile, "-out=" + planFile}
	if destroy {
		args = append(args, "-destroy")
	}
	if err := session.run(ctx, nil, args...); err != nil {
		_ = os.Remove(planFile)
		return "", "", err
	}
	if err := os.Chmod(planFile, 0o600); err != nil {
		return "", "", errors.New("protect Terraform saved plan")
	}
	digest, err := fileSHA256(planFile, maxTerraformPlanBytes)
	if err != nil {
		return "", "", fmt.Errorf("read Terraform saved plan digest: %w", err)
	}
	return planFile, digest, nil
}

// Apply applies only a private saved plan in the reservation workspace, and
// only when that plan still hashes to approvedDigest, the digest Plan returned
// and the caller recorded as its apply intent. It never retries a failed or
// interrupted apply; the caller must reconcile first.
func (session *TerraformSession) Apply(ctx context.Context, planFile, approvedDigest string) error {
	if err := session.validate(ctx); err != nil {
		return err
	}
	if err := requirePrivateFileInside(session.workspace, planFile, maxTerraformPlanBytes); err != nil {
		return fmt.Errorf("validate Terraform saved plan: %w", err)
	}
	if err := requireApprovedPlan(planFile, approvedDigest); err != nil {
		return err
	}
	return session.run(ctx, nil, "apply", "-input=false", "-no-color", planFile)
}

// StatePull retrieves remote state through the reservation-bound backend.
func (session *TerraformSession) StatePull(ctx context.Context) ([]byte, error) {
	if err := session.validate(ctx); err != nil {
		return nil, err
	}
	output := &boundedTerraformBuffer{limit: maxTerraformStateBytes}
	if err := session.run(ctx, output, "state", "pull"); err != nil {
		clear(output.data)
		return nil, err
	}
	return output.data, nil
}

func (session *TerraformSession) run(ctx context.Context, stdout io.Writer, args ...string) error {
	if ctx == nil || session == nil || session.runtime == nil || len(args) == 0 {
		return errors.New("invalid Terraform command")
	}
	commandCtx, cancel := context.WithTimeout(ctx, session.runtime.config.OperationTimeout)
	defer cancel()
	command := exec.CommandContext(commandCtx, terraformCommandPath(session.runtime.config), args...)
	command.Dir = session.runtime.config.EnvironmentDirectory
	command.Env = append(append([]string(nil), session.environment...),
		providerTrustEnvironment(session.runtime.config, goruntime.GOOS, args)...)
	command.Stdout = stdout
	if command.Stdout == nil {
		command.Stdout = io.Discard
	}
	stderrBuf := &boundedStderrBuffer{limit: maxTerraformDiagnosticBytes}
	defer stderrBuf.Clear()
	command.Stderr = stderrBuf
	command.WaitDelay = 2 * time.Second
	if err := command.Run(); err != nil {
		var saved string
		if session.runtime.config.DiagnosticDirectory != "" {
			saved = saveTerraformDiagnostics(session.runtime.config.DiagnosticDirectory, args[0], stderrBuf.Bytes())
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return fmt.Errorf("Terraform command canceled: %w%s", ctx.Err(), saved)
		}
		return classifyTerraformError(args[0], err, commandCtx.Err(), stderrBuf.Bytes(), saved)
	}
	return nil
}

const maxTerraformDiagnosticBytes = 64 << 10

func validTerraformDiagnosticDirectory(config TerraformConfig) error {
	directory := config.DiagnosticDirectory
	if directory == "" {
		return nil
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory ||
		pathInside(config.EnvironmentDirectory, directory) ||
		filepath.Clean(config.EnvironmentDirectory) == directory {
		return errors.New("Terraform diagnostic directory must be absolute and outside the source environment")
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return errors.New("Terraform diagnostic directory must be an existing owner-only directory")
	}
	return nil
}

// saveTerraformDiagnostics writes captured stderr to a new owner-only file
// and returns a suffix naming it, or "" when diagnostics are disabled.
func saveTerraformDiagnostics(directory, command string, data []byte) string {
	if directory == "" {
		return ""
	}
	file, err := os.CreateTemp(directory, "tofu-"+command+"-*.stderr")
	if err != nil {
		return " (stderr could not be saved)"
	}
	path := file.Name()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return " (stderr could not be saved)"
	}
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(path)
		return " (stderr could not be saved)"
	}
	return " (stderr saved to " + path + ")"
}

func (session *TerraformSession) validate(ctx context.Context) error {
	if session == nil || session.runtime == nil || ctx == nil ||
		!store.ValidID(session.reservationID) || session.workspace == "" ||
		len(session.environment) == 0 {
		return errors.New("invalid Terraform session")
	}
	return ctx.Err()
}

func secureDirectory(directory string) error {
	if !filepath.IsAbs(directory) {
		return errors.New("directory path must be absolute")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("directory is not a real directory")
	}
	return os.Chmod(directory, 0o700)
}

func requirePrivateFileInside(root, file string, limit int64) error {
	if !filepath.IsAbs(root) || !filepath.IsAbs(file) || !pathInside(root, file) {
		return errors.New("Terraform file must be inside its reservation workspace")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() < 1 || info.Size() > limit || privatefile.Check(file) != nil {
		return errors.New("Terraform file must be private, bounded, and regular")
	}
	return nil
}

func pathInside(root, candidate string) bool {
	relative, err := filepath.Rel(filepath.Clean(root), filepath.Clean(candidate))
	return err == nil && relative != "." && relative != ".." &&
		!strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func fileSHA256(file string, limit int64) (string, error) {
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 ||
		info.Size() < 1 || info.Size() > limit {
		return "", errors.New("file is not a bounded regular file")
	}
	handle, err := os.Open(file)
	if err != nil {
		return "", errors.New("file cannot be opened")
	}
	defer handle.Close()
	opened, err := handle.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) ||
		opened.Size() != info.Size() || opened.Size() > limit {
		return "", errors.New("file changed while being opened")
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(handle, limit+1))
	if err != nil || count != opened.Size() {
		return "", errors.New("file digest failed or changed")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

type boundedTerraformBuffer struct {
	data  []byte
	limit int
}

func (buffer *boundedTerraformBuffer) Write(data []byte) (int, error) {
	if buffer == nil || buffer.limit < len(buffer.data) ||
		len(data) > buffer.limit-len(buffer.data) {
		return 0, errors.New("Terraform output limit exceeded")
	}
	buffer.data = append(buffer.data, data...)
	return len(data), nil
}

// terraformBaseEnvironment deliberately excludes the service process
// environment: Terraform providers and provisioner plugins must not inherit
// unrelated credentials (for example GitHub, database, or cloud tokens).
func terraformBaseEnvironment(workspace string) []string {
	return []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + workspace,
		"LANG=C.UTF-8",
		"TF_IN_AUTOMATION=1",
	}
}

func wrapperEnvironment(config TerraformConfig, existing []string) []string {
	values := make(map[string]string, len(existing)+3)
	for _, entry := range existing {
		key, value, found := strings.Cut(entry, "=")
		if found {
			values[key] = value
		}
	}
	values["PATH"] = filepath.Dir(config.BinaryPath) + ":/usr/bin:/bin"
	values["HOME"] = config.WrapperHome
	values["RA8_TOFU_ENV"] = filepath.Base(config.EnvironmentDirectory)
	result := make([]string, 0, len(values))
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	return result
}

func terraformCommandPath(config TerraformConfig) string {
	if config.CommandWrapper != "" {
		return config.CommandWrapper
	}
	return config.BinaryPath
}
