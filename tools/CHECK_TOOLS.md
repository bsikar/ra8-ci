# Firmware gate tools

These Zig tools moved here from ra8-firmware (RA8FW-963) with their history.
They are the firmware's former CI gate checks. ra8-firmware no longer runs
CI itself; ra8ci owns the gates and will wire these back in when it runs the
firmware's checks (RA8FW-355). Most have a Go counterpart under
`tools/ra8ci/internal/` that ra8ci already runs.

`tools/check_txm_module_relocs` did not move: the firmware build still uses it.
