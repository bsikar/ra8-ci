# Firmware gate tools

Most former Zig CI gate tools have been superseded by Go implementations under
`engine/` and wired into `catalog/tasks.json`.

Only these three Zig checkers remain in `tools/`:

- `tools/check_build_shard_union`
- `tools/check_example_board_pins`
- `tools/check_host_build_entrypoints`
