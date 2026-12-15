// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package catalog

import "testing"

// TestValidateHILArtifact judges the artifact declaration every HIL task
// states: one non-HIL producer by name and one concrete checkout-relative
// path, never a glob, never a traversal, never longer than the path the
// agent_artifacts table accepts.
func TestValidateHILArtifact(t *testing.T) {
	valid := HILArtifact{FromTask: "build-ek-ra8d2", Path: "examples/ek_ra8d2/build/ek_ra8d2.elf"}
	if err := validateHILArtifact(valid); err != nil {
		t.Fatalf("validateHILArtifact(valid) = %v, want nil", err)
	}
	invalid := map[string]HILArtifact{
		"empty producer":      {FromTask: "", Path: "examples/ek_ra8d2/build/ek_ra8d2.elf"},
		"long producer":       {FromTask: string(make([]byte, 129)), Path: "examples/ek_ra8d2/build/ek_ra8d2.elf"},
		"empty path":          {FromTask: "build-ek-ra8d2", Path: ""},
		"absolute path":       {FromTask: "build-ek-ra8d2", Path: "/etc/firmware.elf"},
		"traversal path":      {FromTask: "build-ek-ra8d2", Path: "../escape.elf"},
		"glob path":           {FromTask: "build-ek-ra8d2", Path: "examples/*/build/*.elf"},
		"metachar path":       {FromTask: "build-ek-ra8d2", Path: "out?[1].elf"},
		"space in path":       {FromTask: "build-ek-ra8d2", Path: "out put.elf"},
		"backslash in path":   {FromTask: "build-ek-ra8d2", Path: `examples\\build\\fw.elf`},
		"path over the bound": {FromTask: "build-ek-ra8d2", Path: string(make([]byte, 257))},
	}
	for name, artifact := range invalid {
		if err := validateHILArtifact(artifact); err == nil {
			t.Fatalf("validateHILArtifact(%s) = nil, want an error", name)
		}
	}
}

// TestValidateHILTaskMetadataRequiresTheArtifact pins the fail-closed
// default: a HIL task without an artifact declaration is refused by
// catalog validation, because dispatch refuses a flash without its pinned
// digest and the catalog is where that refusal belongs.
func TestValidateHILTaskMetadataRequiresTheArtifact(t *testing.T) {
	hil := HILTask{
		BoardID: "hil-01", BoardModel: "EK-RA8D2",
		ManifestPath: "examples/ek_ra8d2/hil.conf", ProgramFamily: "demo",
		ObservationStep: "observe", Mode: "alive", FlashRestoreSeconds: 30,
	}
	if err := ValidateHILTaskMetadata(hil); err == nil {
		t.Fatal("ValidateHILTaskMetadata() with no artifact = nil, want an error")
	}
	hil.Artifact = HILArtifact{FromTask: "build-ek-ra8d2", Path: "examples/ek_ra8d2/build/ek_ra8d2.elf"}
	if err := ValidateHILTaskMetadata(hil); err != nil {
		t.Fatalf("ValidateHILTaskMetadata() with an artifact = %v, want nil", err)
	}
}

// TestValidateHILProducers judges the cross-task half of the declaration:
// the producer must exist in this catalog and must not itself run on a
// board, because only a checkout attempt files agent artifacts.
func TestValidateHILProducers(t *testing.T) {
	hilTask := Task{Name: "hil-ek-ra8d2", Scope: "hil",
		HIL: &HILTask{BoardID: "hil-01", Artifact: HILArtifact{FromTask: "build-ek-ra8d2", Path: "examples/ek_ra8d2/build/ek_ra8d2.elf"}}}
	build := Task{Name: "build-ek-ra8d2", Scope: "build"}
	if err := validateHILProducers(map[string]Task{hilTask.Name: hilTask, build.Name: build}); err != nil {
		t.Fatalf("validateHILProducers(valid) = %v, want nil", err)
	}
	missing := Task{Name: "hil-lonely", Scope: "hil",
		HIL: &HILTask{BoardID: "hil-01", Artifact: HILArtifact{FromTask: "nowhere", Path: "out.elf"}}}
	if err := validateHILProducers(map[string]Task{missing.Name: missing}); err == nil {
		t.Fatal("validateHILProducers(producer missing) = nil, want an error")
	}
	boardProducer := Task{Name: "hil-other", Scope: "hil",
		HIL: &HILTask{BoardID: "hil-02", Artifact: HILArtifact{FromTask: "build-x", Path: "out.elf"}}}
	if err := validateHILProducers(map[string]Task{hilTask.Name: hilTask, boardProducer.Name: boardProducer}); err == nil {
		t.Fatal("validateHILProducers(HIL producer) = nil, want an error")
	}
}

func TestValidateReviewedHILTaskAdmitsJLinkMemprobe(t *testing.T) {
	producer := Task{
		Name:            "eil-ek-ra8d2",
		Version:         1,
		Tier:            "optional",
		Scope:           "safe-local-write-working-tree",
		OS:              []string{"linux"},
		Capabilities:    []string{},
		ArgsSchema:      ArgsSchema{Positional: []string{}, Flags: []string{}},
		DeadlineSeconds: 7200,
		BoardPolicy:     "none",
		Steps: []Step{
			{Name: "emu-smoke", Program: "bash", Args: []string{"scripts/emu/smoke.sh"}},
			{Name: "eil-digest", Program: "ra8ci:eil-digest", Args: []string{"examples/ek_ra8d2/*/*/build/*.elf"}},
		},
		Outputs: []string{"examples/ek_ra8d2/hw_validated/hil/blink/build/blink.elf"},
		Retry:   RetryPolicy{MaxAttempts: 1},
	}
	hilTask := Task{
		Name:            "hil-ek-ra8d2",
		Version:         1,
		Tier:            "optional",
		Scope:           "hil",
		OS:              []string{"linux"},
		Capabilities:    []string{},
		ArgsSchema:      ArgsSchema{Positional: []string{}, Flags: []string{}},
		DeadlineSeconds: 300,
		BoardPolicy:     "exclusive",
		HIL: &HILTask{
			BoardID:                    "ek-ra8d2",
			BoardModel:                 "EK-RA8D2",
			ManifestPath:               "examples/ek_ra8d2/hw_validated/hil/blink/hil.conf",
			ProgramFamily:              "blink",
			Mode:                       "jlink_memprobe",
			ObservationStep:            "observe",
			FlashRestoreSeconds:        30,
			TimeoutDeclared:            true,
			TimeoutSeconds:             30,
			SafetyMaximumSeconds:       120,
			HandoffSafeStepSeconds:     45,
			HandoffRestoreProbeSeconds: 30,
			Artifact: HILArtifact{
				FromTask: "eil-ek-ra8d2",
				Path:     "examples/ek_ra8d2/hw_validated/hil/blink/build/blink.elf",
			},
		},
		Steps: []Step{
			{
				Name:    "observe",
				Program: "bash",
				Args: []string{
					"scripts/hil/jlink_memprobe.sh",
					"--hex", "examples/ek_ra8d2/hw_validated/hil/blink/build/blink.elf",
					"--symbol", "g_blink_tick",
					"--min-advance", "5",
					"--seconds", "3",
					"--app-name", "blink",
				},
			},
		},
		Outputs: []string{},
		Retry:   RetryPolicy{MaxAttempts: 1},
	}
	if err := ValidateTask(hilTask); err != nil {
		t.Fatalf("ValidateTask(hilTask) = %v, want nil", err)
	}
	if err := ValidateReviewedTask(hilTask); err != nil {
		t.Fatalf("ValidateReviewedTask(hilTask) = %v, want nil", err)
	}
	if err := validateHILProducers(map[string]Task{producer.Name: producer, hilTask.Name: hilTask}); err != nil {
		t.Fatalf("validateHILProducers(valid) = %v, want nil", err)
	}
	hilTask.HIL.Artifact.FromTask = "missing-producer"
	if err := validateHILProducers(map[string]Task{producer.Name: producer, hilTask.Name: hilTask}); err == nil {
		t.Fatal("validateHILProducers(missing) = nil, want error")
	}
	hilTask.Steps[0].Args[0] = "scripts/hil/unreviewed.sh"
	if err := ValidateReviewedTask(hilTask); err == nil {
		t.Fatal("ValidateReviewedTask(unreviewed script) = nil, want error")
	}
}

func TestValidateReviewedHILTaskAdmitsZigOutJLinkMemprobe(t *testing.T) {
	producer := Task{
		Name:            "eil-ek-ra8d2",
		Version:         1,
		Tier:            "optional",
		Scope:           "safe-local-write-working-tree",
		OS:              []string{"linux"},
		Capabilities:    []string{},
		ArgsSchema:      ArgsSchema{Positional: []string{}, Flags: []string{}},
		DeadlineSeconds: 7200,
		BoardPolicy:     "none",
		Steps: []Step{
			{Name: "emu-smoke", Program: "bash", Args: []string{"scripts/emu/smoke.sh"}},
			{Name: "eil-digest", Program: "ra8ci:eil-digest", Args: []string{"zig-out/arm/*.elf"}},
		},
		Outputs: []string{"zig-out/arm/*.elf"},
		Retry:   RetryPolicy{MaxAttempts: 1},
	}
	hilTask := Task{
		Name:            "hil-ek-ra8d2",
		Version:         1,
		Tier:            "optional",
		Scope:           "hil",
		OS:              []string{"linux"},
		Capabilities:    []string{},
		ArgsSchema:      ArgsSchema{Positional: []string{}, Flags: []string{}},
		DeadlineSeconds: 300,
		BoardPolicy:     "exclusive",
		HIL: &HILTask{
			BoardID:                    "ek-ra8d2",
			BoardModel:                 "EK-RA8D2",
			ManifestPath:               "examples/ek_ra8d2/hw_validated/hil/blink/hil.conf",
			ProgramFamily:              "blink",
			Mode:                       "jlink_memprobe",
			ObservationStep:            "observe",
			FlashRestoreSeconds:        30,
			TimeoutDeclared:            true,
			TimeoutSeconds:             30,
			SafetyMaximumSeconds:       120,
			HandoffSafeStepSeconds:     45,
			HandoffRestoreProbeSeconds: 30,
			Artifact: HILArtifact{
				FromTask: "eil-ek-ra8d2",
				Path:     "zig-out/arm/blink.elf",
			},
		},
		Steps: []Step{
			{
				Name:    "observe",
				Program: "bash",
				Args: []string{
					"scripts/hil/jlink_memprobe.sh",
					"--hex", "zig-out/arm/blink.elf",
					"--symbol", "g_blink_tick",
					"--min-advance", "5",
					"--seconds", "3",
					"--app-name", "blink",
				},
			},
		},
		Outputs: []string{},
		Retry:   RetryPolicy{MaxAttempts: 1},
	}
	if err := ValidateTask(hilTask); err != nil {
		t.Fatalf("ValidateTask(hilTask) = %v, want nil", err)
	}
	if err := ValidateReviewedTask(hilTask); err != nil {
		t.Fatalf("ValidateReviewedTask(hilTask) = %v, want nil", err)
	}
	if err := validateHILProducers(map[string]Task{producer.Name: producer, hilTask.Name: hilTask}); err != nil {
		t.Fatalf("validateHILProducers(valid) = %v, want nil", err)
	}
}
