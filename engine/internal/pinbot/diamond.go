// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package pinbot

import (
	"fmt"
	"sort"
)

// DiamondViolation captures one coherence or DAG isolation violation.
type DiamondViolation struct {
	Code       string `json:"code"`
	Dependency string `json:"dependency,omitempty"`
	Message    string `json:"message"`
}

// DiamondLeafCheck summarizes the pin comparison for one shared Level-0 leaf.
type DiamondLeafCheck struct {
	Dependency   string `json:"dependency"`
	FirmwareURL  string `json:"firmware_url,omitempty"`
	FirmwareHash string `json:"firmware_hash,omitempty"`
	EmulatorURL  string `json:"emulator_url,omitempty"`
	EmulatorHash string `json:"emulator_hash,omitempty"`
	Match        bool   `json:"match"`
}

// DiamondInput supplies the manifests checked by CheckDiamondPins.
type DiamondInput struct {
	Firmware       ZonManifest
	Emulator       ZonManifest
	Harness        *ZonManifest
	TestsEIL       *ZonManifest
	Leaves         []ZonManifest
	AllowLocalPath bool
}

// DiamondReport is the structured result of check_diamond_pins.
type DiamondReport struct {
	OK         bool               `json:"ok"`
	LeafChecks []DiamondLeafCheck `json:"leaf_checks"`
	Violations []DiamondViolation `json:"violations,omitempty"`
}

// CheckDiamondPins verifies RFC 0002 Rev 2 §1.1-1.3 DAG invariants:
//   - Level-0 leaves (when provided) have zero dependencies and canonical fingerprints.
//   - ra8-firmware root build.zig.zon never pins ra8_emulator or zig_mcp.
//   - ra8-emulator pins zig_mcp only with .lazy = true when present.
//   - fw_rpc and ra8_target_model hashes and URLs match identically across
//     ra8-firmware/build.zig.zon and ra8-emulator/build.zig.zon.
//   - tools/eil_harness/build.zig.zon (when provided) pins ra8_emulator, never
//     pins zig_mcp, and never diverges from root shared leaf pins.
func CheckDiamondPins(in DiamondInput) DiamondReport {
	report := DiamondReport{OK: true}
	addViolation := func(code, dep, msg string) {
		report.OK = false
		report.Violations = append(report.Violations, DiamondViolation{
			Code:       code,
			Dependency: dep,
			Message:    msg,
		})
	}

	if _, hasEmu := in.Firmware.Dependencies[EmulatorDepName]; hasEmu {
		addViolation(
			"root_emulator_pin",
			EmulatorDepName,
			"ra8-firmware root build.zig.zon must not pin ra8_emulator; isolate it in "+FirmwareHarnessZonPath,
		)
	}
	if _, hasMCP := in.Firmware.Dependencies[ZigMCPDepName]; hasMCP {
		addViolation(
			"firmware_zig_mcp_pin",
			ZigMCPDepName,
			"ra8-firmware root build.zig.zon must never pin zig_mcp (zig-mcp terminates at Wave 1)",
		)
	}

	if mcpDep, hasMCP := in.Emulator.Dependencies[ZigMCPDepName]; hasMCP {
		if !mcpDep.Lazy {
			addViolation(
				"emulator_zig_mcp_not_lazy",
				ZigMCPDepName,
				"ra8-emulator build.zig.zon must declare .lazy = true on zig_mcp",
			)
		}
	}

	for _, leaf := range SharedDiamondLeaves() {
		fwDep, fwOK := in.Firmware.Dependencies[leaf.DepName]
		emuDep, emuOK := in.Emulator.Dependencies[leaf.DepName]
		check := DiamondLeafCheck{
			Dependency:   leaf.DepName,
			FirmwareURL:  fwDep.URL,
			FirmwareHash: fwDep.Hash,
			EmulatorURL:  emuDep.URL,
			EmulatorHash: emuDep.Hash,
			Match:        true,
		}
		if !fwOK {
			check.Match = false
			addViolation("missing_firmware_leaf", leaf.DepName,
				fmt.Sprintf("ra8-firmware/build.zig.zon is missing required leaf %q", leaf.DepName))
		}
		if !emuOK {
			check.Match = false
			addViolation("missing_emulator_leaf", leaf.DepName,
				fmt.Sprintf("ra8-emulator/build.zig.zon is missing required leaf %q", leaf.DepName))
		}
		if fwOK && emuOK {
			if !in.AllowLocalPath && (fwDep.Hash == "" || emuDep.Hash == "") {
				check.Match = false
				addViolation("missing_pin_hash", leaf.DepName,
					fmt.Sprintf("shared leaf %q must specify non-empty .hash in both firmware (%q) and emulator (%q)",
						leaf.DepName, fwDep.Hash, emuDep.Hash))
			}
			if fwDep.Hash != emuDep.Hash {
				check.Match = false
				addViolation("diamond_hash_skew", leaf.DepName,
					fmt.Sprintf("diamond hash skew for %q: ra8-firmware=%q vs ra8-emulator=%q",
						leaf.DepName, fwDep.Hash, emuDep.Hash))
			}
			if fwDep.URL != emuDep.URL {
				check.Match = false
				addViolation("diamond_url_skew", leaf.DepName,
					fmt.Sprintf("diamond URL skew for %q: ra8-firmware=%q vs ra8-emulator=%q",
						leaf.DepName, fwDep.URL, emuDep.URL))
			}
		}
		report.LeafChecks = append(report.LeafChecks, check)
	}

	if in.Harness != nil {
		if emuPin, hasEmu := in.Harness.Dependencies[EmulatorDepName]; !hasEmu {
			addViolation("missing_harness_emulator", EmulatorDepName,
				FirmwareHarnessZonPath+" must pin ra8_emulator")
		} else if !in.AllowLocalPath && emuPin.Hash == "" {
			addViolation("missing_harness_emulator_hash", EmulatorDepName,
				FirmwareHarnessZonPath+" ra8_emulator pin must specify non-empty .hash")
		}
		if _, hasMCP := in.Harness.Dependencies[ZigMCPDepName]; hasMCP {
			addViolation("harness_zig_mcp_pin", ZigMCPDepName,
				FirmwareHarnessZonPath+" must never pin zig_mcp")
		}
		for _, leaf := range SharedDiamondLeaves() {
			if hDep, hasLeaf := in.Harness.Dependencies[leaf.DepName]; hasLeaf {
				fwDep := in.Firmware.Dependencies[leaf.DepName]
				if hDep.Hash != fwDep.Hash || hDep.URL != fwDep.URL {
					addViolation("harness_leaf_skew", leaf.DepName,
						fmt.Sprintf("%s %q pin (%s, %s) diverges from root ra8-firmware (%s, %s)",
							FirmwareHarnessZonPath, leaf.DepName, hDep.Hash, hDep.URL, fwDep.Hash, fwDep.URL))
				}
			}
		}
	}

	if in.TestsEIL != nil {
		if _, hasMCP := in.TestsEIL.Dependencies[ZigMCPDepName]; hasMCP {
			addViolation("tests_eil_zig_mcp_pin", ZigMCPDepName,
				FirmwareTestsEILZonPath+" must never pin zig_mcp")
		}
		if emuPin, hasEmu := in.TestsEIL.Dependencies[EmulatorDepName]; hasEmu {
			if !in.AllowLocalPath && emuPin.Hash == "" {
				addViolation("missing_tests_eil_emulator_hash", EmulatorDepName,
					FirmwareTestsEILZonPath+" ra8_emulator pin must specify non-empty .hash")
			}
			if in.Harness != nil {
				if hEmu, hasHEmu := in.Harness.Dependencies[EmulatorDepName]; hasHEmu {
					if emuPin.Hash != hEmu.Hash || emuPin.URL != hEmu.URL {
						addViolation("tests_eil_emulator_skew", EmulatorDepName,
							fmt.Sprintf("%s ra8_emulator pin (%s, %s) diverges from %s (%s, %s)",
								FirmwareTestsEILZonPath, emuPin.Hash, emuPin.URL, FirmwareHarnessZonPath, hEmu.Hash, hEmu.URL))
					}
				}
			}
		}
		for _, leaf := range SharedDiamondLeaves() {
			if tDep, hasLeaf := in.TestsEIL.Dependencies[leaf.DepName]; hasLeaf {
				fwDep := in.Firmware.Dependencies[leaf.DepName]
				if tDep.Hash != fwDep.Hash || tDep.URL != fwDep.URL {
					addViolation("tests_eil_leaf_skew", leaf.DepName,
						fmt.Sprintf("%s %q pin (%s, %s) diverges from root ra8-firmware (%s, %s)",
							FirmwareTestsEILZonPath, leaf.DepName, tDep.Hash, tDep.URL, fwDep.Hash, fwDep.URL))
				}
			}
		}
	}

	for _, leafMan := range in.Leaves {
		spec, known := LookupLeafByDep(leafMan.Name)
		if !known {
			addViolation("unknown_leaf_manifest", leafMan.Name,
				fmt.Sprintf("manifest %q is not a canonical Level-0 leaf", leafMan.Name))
			continue
		}
		if len(leafMan.Dependencies) != 0 {
			depNames := make([]string, 0, len(leafMan.Dependencies))
			for name := range leafMan.Dependencies {
				depNames = append(depNames, name)
			}
			sort.Strings(depNames)
			addViolation("leaf_non_empty_deps", leafMan.Name,
				fmt.Sprintf("Level-0 leaf %q must have .dependencies = .{}, found %v", leafMan.Name, depNames))
		}
		if !leafMan.HasFingerprint || leafMan.Fingerprint != spec.Fingerprint {
			addViolation("leaf_fingerprint_mismatch", leafMan.Name,
				fmt.Sprintf("Level-0 leaf %q fingerprint 0x%x does not match canonical 0x%x",
					leafMan.Name, leafMan.Fingerprint, spec.Fingerprint))
		}
	}

	return report
}
