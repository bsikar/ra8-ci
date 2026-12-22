// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/privatefile"
)

func terraformLifecycleOutcome(kind string, hasStateRunner, vmAbsent bool, vmStatus string) (string, error) {
	switch kind {
	case "clone":
		if hasStateRunner && !vmAbsent && vmStatus == "stopped" {
			return "succeeded", nil
		}
		if !hasStateRunner && vmAbsent {
			return "failed", nil
		}
	case "start":
		if hasStateRunner && !vmAbsent && vmStatus == "running" {
			return "succeeded", nil
		}
		if hasStateRunner && !vmAbsent && vmStatus == "stopped" {
			return "failed", nil
		}
	case "stop":
		if hasStateRunner && !vmAbsent && vmStatus == "stopped" {
			return "succeeded", nil
		}
		if hasStateRunner && !vmAbsent && vmStatus == "running" {
			return "failed", nil
		}
	case "destroy":
		if !hasStateRunner && vmAbsent {
			return "succeeded", nil
		}
		if hasStateRunner && !vmAbsent && vmStatus == "stopped" {
			return "failed", nil
		}
	}
	return "", &TerraformError{
		Kind:     TerraformErrorStateDrift,
		Command:  "reconcile",
		ExitCode: -1,
		Detail:   "Terraform state and independent provider observation are inconsistent",
	}
}

func terraformRunnerStateIdentity(reservationID string) string {
	digest := sha256.Sum256([]byte("ra8ci-runner-terraform-state:" + reservationID))
	return hex.EncodeToString(digest[:])
}

func writeTerraformVariables(workspace, operationID string, body []byte) (string, error) {
	if !store.ValidID(operationID) {
		return "", errors.New("invalid Terraform operation input")
	}
	directory := filepath.Join(workspace, operationID)
	if err := secureDirectory(directory); err != nil {
		return "", err
	}
	file := filepath.Join(directory, "runner.tfvars.json")
	handle, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", errors.New("create private Terraform runner input")
	}
	if err := privatefile.RestrictFile(handle); err != nil {
		_ = handle.Close()
		_ = os.Remove(file)
		return "", errors.New("protect private Terraform runner input")
	}
	written, writeErr := handle.Write(body)
	syncErr := handle.Sync()
	closeErr := handle.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || written != len(body) {
		_ = os.Remove(file)
		return "", errors.New("persist private Terraform runner input")
	}
	return file, nil
}

func terraformModuleDigest(environment, module string) (string, error) {
	envDigest, err := digestTerraformTree(environment)
	if err != nil {
		return "", err
	}
	moduleDigest, err := digestTerraformTree(module)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256([]byte(envDigest + ":" + moduleDigest))
	return hex.EncodeToString(hash[:]), nil
}

func walkTerraformSourceFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path != root && entry.IsDir() && entry.Name() == ".terraform" {
			return filepath.SkipDir
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("Terraform source tree contains a symlink")
		}
		if !entry.IsDir() {
			if !entry.Type().IsRegular() {
				return errors.New("Terraform source tree contains a non-regular file")
			}
			files = append(files, path)
		}
		return nil
	})
	if err != nil || len(files) == 0 || len(files) > 4096 {
		return nil, errors.New("Terraform source tree is unavailable or unbounded")
	}
	sort.Strings(files)
	return files, nil
}

func digestTerraformTree(root string) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	files, err := walkTerraformSourceFiles(root)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	var total int64
	for _, file := range files {
		relative, err := filepath.Rel(root, file)
		if err != nil {
			return "", err
		}
		info, err := os.Stat(file)
		if err != nil || total > 64<<20-info.Size() {
			return "", errors.New("Terraform source tree exceeds its size bound")
		}
		total += info.Size()
		if _, err := io.WriteString(hash, relative+"\x00"); err != nil {
			return "", err
		}
		handle, err := os.Open(file)
		if err != nil {
			return "", errors.New("Terraform source file cannot be opened")
		}
		_, copyErr := io.Copy(hash, io.LimitReader(handle, info.Size()+1))
		closeErr := handle.Close()
		if copyErr != nil || closeErr != nil {
			return "", errors.New("Terraform source digest failed")
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func validateTerraformStateHeader(state map[string]json.RawMessage) error {
	if _, encrypted := state["encrypted_data"]; encrypted {
		return errors.New("Terraform state identity is malformed: state is still encrypted")
	}
	var version int
	var serial int64
	var lineage, terraformVersion string
	switch {
	case json.Unmarshal(state["version"], &version) != nil || version != 4:
		return errors.New("Terraform state identity is malformed: version is not 4")
	case json.Unmarshal(state["serial"], &serial) != nil || serial < 0:
		return errors.New("Terraform state identity is malformed: serial is not a non-negative integer")
	case json.Unmarshal(state["lineage"], &lineage) != nil || !terraformRunnerLineagePattern.MatchString(lineage):
		return errors.New("Terraform state identity is malformed: lineage is not lowercase 8-4-4-4-12 hex")
	case json.Unmarshal(state["terraform_version"], &terraformVersion) != nil ||
		!terraformRunnerVersionPattern.MatchString(terraformVersion):
		return errors.New("Terraform state identity is malformed: terraform_version is not MAJOR.MINOR.PATCH")
	}
	return nil
}

func verifyTerraformRunnerResource(resource map[string]json.RawMessage, vm store.RunnerVM, resourceType, resourceName string,
	verifyFn func(map[string]json.RawMessage, labsupply.TerraformStateVerifyInput) error) (bool, error) {
	var actualType, actualName string
	_ = json.Unmarshal(resource["type"], &actualType)
	_ = json.Unmarshal(resource["name"], &actualName)
	if actualType != resourceType || actualName != resourceName {
		return false, nil
	}
	var instances []json.RawMessage
	if json.Unmarshal(resource["instances"], &instances) != nil || len(instances) != 1 {
		return false, errors.New("Terraform runner resource instance count is invalid")
	}
	var instance map[string]json.RawMessage
	if json.Unmarshal(instances[0], &instance) != nil {
		return false, errors.New("Terraform runner resource instance is malformed")
	}
	var attributes map[string]json.RawMessage
	if json.Unmarshal(instance["attributes"], &attributes) != nil {
		return false, errors.New("Terraform runner resource attributes are malformed")
	}
	if verifyFn == nil {
		return false, errors.New("Terraform state resource verifier is required")
	}
	err := verifyFn(attributes, labsupply.TerraformStateVerifyInput{
		ReservationID:       vm.ID,
		CreationOperationID: vm.CreationOperationID,
		RunID:               store.ReservationRunID(vm.ID),
		InstanceID:          vm.InstanceID,
		Name:                vm.Name,
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

func visitTerraformRunnerModule(module map[string]json.RawMessage, vm store.RunnerVM, count *int, resourceType, resourceName string,
	verifyFn func(map[string]json.RawMessage, labsupply.TerraformStateVerifyInput) error) error {
	var resources []json.RawMessage
	if raw := module["resources"]; len(raw) > 0 {
		if err := json.Unmarshal(raw, &resources); err != nil {
			return errors.New("Terraform resource state is malformed")
		}
	}
	for _, raw := range resources {
		var resource map[string]json.RawMessage
		if json.Unmarshal(raw, &resource) != nil {
			return errors.New("Terraform resource state is malformed")
		}
		matched, err := verifyTerraformRunnerResource(resource, vm, resourceType, resourceName, verifyFn)
		if err != nil {
			return err
		}
		if matched {
			*count++
		}
	}
	var children []json.RawMessage
	if raw := module["child_modules"]; len(raw) > 0 {
		if json.Unmarshal(raw, &children) != nil {
			return errors.New("Terraform child module state is malformed")
		}
	}
	for _, raw := range children {
		var child map[string]json.RawMessage
		if json.Unmarshal(raw, &child) != nil {
			return errors.New("Terraform child module state is malformed")
		}
		if err := visitTerraformRunnerModule(child, vm, count, resourceType, resourceName, verifyFn); err != nil {
			return err
		}
	}
	return nil
}

func terraformStateHasRunner(body []byte, vm store.RunnerVM, expectedType, expectedName string,
	verifyFn func(map[string]json.RawMessage, labsupply.TerraformStateVerifyInput) error) (bool, error) {
	if len(body) == 0 || len(body) > maxTerraformStateBytes {
		return false, errors.New("Terraform state is empty or exceeds its bound")
	}
	var state map[string]json.RawMessage
	if err := json.Unmarshal(body, &state); err != nil {
		return false, errors.New("Terraform state is malformed")
	}
	if err := validateTerraformStateHeader(state); err != nil {
		return false, err
	}
	count := 0
	if err := visitTerraformRunnerModule(state, vm, &count, expectedType, expectedName, verifyFn); err != nil {
		return false, err
	}
	if count > 1 {
		return false, errors.New("Terraform state contains duplicate runner resources")
	}
	return count == 1, nil
}
