// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

// Package pinbot implements the 2-wave lockstep dependency propagation bot
// (ra8-pin-bot), the check_diamond_pins coherence gate, and the cross-repo
// silicon parity dispatch helper defined in RFC 0002 Rev 2.
package pinbot

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	// Owner is the canonical GitHub organization/user for the RA8 DAG.
	Owner = "bsikar"

	// DefaultTargetBranch is the integration branch for emulator and firmware PRs.
	DefaultTargetBranch = "dev"

	// EmulatorRepo is the Level-1 emulator repository.
	EmulatorRepo = "bsikar/ra8-emulator"

	// FirmwareRepo is the Level-2 firmware repository.
	FirmwareRepo = "bsikar/ra8-firmware"

	// FirmwareHarnessZonPath is the isolated sub-package ZON holding ra8_emulator.
	FirmwareHarnessZonPath = "tools/eil_harness/build.zig.zon"

	// EmulatorDepName is the Zig package identifier for ra8-emulator.
	EmulatorDepName = "ra8_emulator"

	// ZigMCPDepName is the Zig package identifier for zig-mcp.
	ZigMCPDepName = "zig_mcp"

	// TargetModelDepName is the Zig package identifier for ra8-target-model.
	TargetModelDepName = "ra8_target_model"

	// FWRPCDepName is the Zig package identifier for fw-rpc.
	FWRPCDepName = "fw_rpc"

	// EmulatorFingerprint is the Zig package fingerprint for bsikar/ra8-emulator.
	EmulatorFingerprint uint64 = 0xd7a6ec1532845ea
)

// LeafSpec describes one Level-0 zero-dependency leaf repository in the DAG.
type LeafSpec struct {
	DepName              string
	Repo                 string
	Fingerprint          uint64
	EmulatorLazy         bool
	PropagatesToFirmware bool
	SiliconParityGated   bool
}

// CanonicalLeaves returns the authoritative Level-0 leaf specifications.
func CanonicalLeaves() []LeafSpec {
	return []LeafSpec{
		{
			DepName:              FWRPCDepName,
			Repo:                 "bsikar/fw-rpc",
			Fingerprint:          0x1b029be59dd8b316,
			EmulatorLazy:         false,
			PropagatesToFirmware: true,
			SiliconParityGated:   false,
		},
		{
			DepName:              TargetModelDepName,
			Repo:                 "bsikar/ra8-target-model",
			Fingerprint:          0xe926d4588da5df3d,
			EmulatorLazy:         false,
			PropagatesToFirmware: true,
			SiliconParityGated:   true,
		},
		{
			DepName:              ZigMCPDepName,
			Repo:                 "bsikar/zig-mcp",
			Fingerprint:          0x1c29ab0b7cd289da,
			EmulatorLazy:         true,
			PropagatesToFirmware: false,
			SiliconParityGated:   false,
		},
	}
}

// LookupLeafByRepo finds a Level-0 leaf by "owner/repo" (case-sensitive).
func LookupLeafByRepo(repo string) (LeafSpec, bool) {
	for _, leaf := range CanonicalLeaves() {
		if leaf.Repo == repo {
			return leaf, true
		}
	}
	return LeafSpec{}, false
}

// LookupLeafByDep finds a Level-0 leaf by its Zig dependency identifier.
func LookupLeafByDep(depName string) (LeafSpec, bool) {
	for _, leaf := range CanonicalLeaves() {
		if leaf.DepName == depName {
			return leaf, true
		}
	}
	return LeafSpec{}, false
}

// SharedDiamondLeaves returns the Level-0 leaves shared by both ra8-emulator
// and ra8-firmware whose pins must remain identical across both manifests.
func SharedDiamondLeaves() []LeafSpec {
	var shared []LeafSpec
	for _, leaf := range CanonicalLeaves() {
		if leaf.PropagatesToFirmware {
			shared = append(shared, leaf)
		}
	}
	return shared
}

var (
	semverTagPattern = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$`)
	commitSHAPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	zigHashPattern   = regexp.MustCompile(`^[a-z0-9_]+-[0-9]+\.[0-9]+\.[0-9]+[^/\s]*-[A-Za-z0-9_-]{32,}$`)
)

// ValidateSemverTag validates a release tag of the form vX.Y.Z (with optional
// pre-release/build suffix).
func ValidateSemverTag(tag string) error {
	if !semverTagPattern.MatchString(tag) {
		return fmt.Errorf("invalid semver tag %q: must match vMAJOR.MINOR.PATCH", tag)
	}
	return nil
}

// ValidateCommitSHA validates a lowercase 40-hex Git commit SHA.
func ValidateCommitSHA(sha string) error {
	if !commitSHAPattern.MatchString(sha) {
		return fmt.Errorf("invalid commit SHA %q: must be 40 lowercase hex characters", sha)
	}
	return nil
}

// ValidateZigHash validates a Zig package content hash (e.g.
// ra8_target_model-0.1.0-Pd-ljctFAABgjgygeIw518k8iNelW8WZ0wZASc28LElN).
func ValidateZigHash(hash string) error {
	if !zigHashPattern.MatchString(hash) {
		return fmt.Errorf("invalid Zig package hash %q", hash)
	}
	return nil
}

// ArchiveTagURL constructs the canonical GitHub tag tarball URL.
func ArchiveTagURL(repo, tag string) (string, error) {
	if err := validateRepoSlug(repo); err != nil {
		return "", err
	}
	if err := ValidateSemverTag(tag); err != nil {
		return "", err
	}
	return fmt.Sprintf("https://github.com/%s/archive/refs/tags/%s.tar.gz", repo, tag), nil
}

// ArchiveCommitURL constructs the canonical GitHub commit tarball URL.
func ArchiveCommitURL(repo, sha string) (string, error) {
	if err := validateRepoSlug(repo); err != nil {
		return "", err
	}
	if err := ValidateCommitSHA(sha); err != nil {
		return "", err
	}
	return fmt.Sprintf("https://github.com/%s/archive/%s.tar.gz", repo, sha), nil
}

// ExtractRefFromArchiveURL validates that rawURL is a canonical GitHub tarball
// archive URL for expectedRepo and returns the referenced tag or commit SHA.
func ExtractRefFromArchiveURL(rawURL, expectedRepo string) (string, error) {
	if err := validateRepoSlug(expectedRepo); err != nil {
		return "", err
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parse archive URL %q: %w", rawURL, err)
	}
	if parsed.Scheme != "https" || parsed.Host != "github.com" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("archive URL %q must be a plain https://github.com URL", rawURL)
	}
	tagPrefix := "/" + expectedRepo + "/archive/refs/tags/"
	if strings.HasPrefix(parsed.Path, tagPrefix) && strings.HasSuffix(parsed.Path, ".tar.gz") {
		tag := strings.TrimSuffix(strings.TrimPrefix(parsed.Path, tagPrefix), ".tar.gz")
		if err := ValidateSemverTag(tag); err != nil {
			return "", fmt.Errorf("archive URL %q: %w", rawURL, err)
		}
		return tag, nil
	}
	commitPrefix := "/" + expectedRepo + "/archive/"
	if strings.HasPrefix(parsed.Path, commitPrefix) && strings.HasSuffix(parsed.Path, ".tar.gz") {
		sha := strings.TrimSuffix(strings.TrimPrefix(parsed.Path, commitPrefix), ".tar.gz")
		if err := ValidateCommitSHA(sha); err != nil {
			return "", fmt.Errorf("archive URL %q: %w", rawURL, err)
		}
		return sha, nil
	}
	return "", fmt.Errorf("archive URL %q does not match expected repository %s", rawURL, expectedRepo)
}

func validateRepoSlug(repo string) error {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 || parts[0] != Owner || parts[1] == "" {
		return fmt.Errorf("repository %q must be under %s/", repo, Owner)
	}
	for _, r := range parts[1] {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return fmt.Errorf("repository %q contains invalid character %q", repo, r)
		}
	}
	return nil
}
