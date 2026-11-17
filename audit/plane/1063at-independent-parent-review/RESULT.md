# Independent parent wrapper review

Bounded ACCEPT for staging, preflight, apply and receive of exact candidate `2a2761afed75316d54353c4fdf06fecd40d0ee03082a62ce2a04c15ffbf236f0`. No blocking finding was observed. Export WITHHELD, topology DESIGN_ONLY, live authority false, actual host execution unproved.

Windows normal and optimized: 16 discovered, 4 passed and 12 explicit Linux/root skips in each. WSL Ubuntu root normal and optimized: all 16 passed in each. Ten independently authored negative controls passed in each Linux mode. All six commands exited zero. Linux commands use `unshare --net --mount --propagation private`; all Python runs use `-I -B`, plus `-O` for optimized runs.

`commands.json` records exact commands, exit codes, UTC start times and logs. `control-sources.json` retains readable temporary runner and extra-control source; no executable helper is part of this report. Controls exercise actual typed parent.main failure output. Extra negative controls cover eight packet selector fields, additional flat member, nonprivate root mode, libc/environment identity changes, apply namespace/receive command mismatches, partial handoff, delayed handoff write, receive context close failure and expiry. Partial or complete retained handoff files after faults never yield accepted public output.

`source-inspection.json` cites and assesses bootstrap/import gates, private staging, identity and environment binding, no-replace probe, actual default adapter and fixed host-wide lock selection, strict phase scope, exclusive phase markers, separate exact decisions and normal-return-only handoff admission after persistence, response construction and closure. The existing suite also checks misleading complete.json, unsupported filesystem primitives and delayed public responses.

`before.json` and `after.json` are identical. All candidate and AP/AR file membership, SHA256SUMS hashes and seals, source-lock hashes and complete dependency-lock maps verified before and after execution. Candidate and predecessor files were never edited.

This acceptance concerns inert wrapper behavior only. Actual target NAS staging and execution, host-wide lock operation, runtime identity, filesystem support and database/NAS service readiness remain unproved. Fresh exact host/preflight evidence and separate current apply/receive decisions remain mandatory for any separately authorized live continuation. No live authority or retry/recovery authority is granted. See `verdict.json` for complete limitations.
