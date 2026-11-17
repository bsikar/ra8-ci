# Separate read-only structural drift classification

## Prerequisites

Read AX REPORT.md and exact AY collector-source.json. AW/AX remain UNKNOWN.
AX observed 'dataset receipt no longer matches host'; no changed field is known.
Verify AP/AR/AS/AT/AV exact seals and AV normal receive bindings before contact.
One new read-only SSH is permitted after source inspection and inert controls.
No NAS staging/writes, Context, mutator, apply/receive replay, export/services,
cleanup, credentials or retry. No subagents, Git/PR/YouTrack writes.

## Suite

1. Inspect AY exact source and verify SHA. It preserves protected handoff/hash/
   boot/host/fresh collector gates, validates the retained historical predecessor
   against its own retained observation, then separately checks desired current
   dataset state/exposure/capacity. It compares structural snapshots in memory.
   Confirm it never converts this classification into operation authority.
2. Exercise the new diff function in an inert fixture using synthetic before/
   current snapshots: unchanged, standard property change, private user property,
   dataset addition/removal, export change, mount change and path change. Verify
   public labels/counts/hashes identify differences and private names/values never
   enter output. Exception text is restricted to the existing public whitelist.
3. After controls pass, dispatch exact verified source/public AP packet through
   one bounded strict-key SSH to truenas with isolated bytecode-free sudo Python.
   Timeout120s, no retries, discard raw streams. Save only parsed classification.
4. Report exact observed changed fields/properties. Do not infer their cause or
   acceptance. Check local evidence unchanged and seal reports in AY. Retain
   readable temporary driver/control source in JSON; do not add .py helpers.

Expected: one bounded public classification or typed UNKNOWN. Neither drift nor
no drift grants export/recovery authority. Export WITHHELD, topology DESIGN_ONLY.
