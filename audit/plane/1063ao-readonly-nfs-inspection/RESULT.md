# Read-only NAS metadata integration finding

The initial read-only inspection did not complete. Its version parsing attempted
JSON decoding of `midclt call system.version` and raised JSONDecodeError. No
completed metadata snapshot, live preflight acceptance, storage transaction or
mutation is claimed from that incomplete inspection.

A separate narrow CLI-shape diagnostic observed return code zero, empty stderr,
and 16 stdout bytes containing the unquoted line `TrueNAS-25.04.0`. That line is
not valid JSON. The output hash and classified result are in cli-shape.json.
No raw command output or private export/client definitions are persisted here.

The sealed 1063am metadata collector uses the same JSON-only version parser.
It therefore fails closed before dataset transaction allocation on this installed
CLI. The deadline fixes and fixture passes do not remove this integration gap.
The next version must recognize the exact supported plain version and, if retained,
the equivalent JSON string while rejecting empty, malformed and mismatched versions.

This is an engineering correction, not a missing credential or operator decision.
Read-only SSH/noninteractive sudo access worked. No dataset/export/service/PVE/
guest/credential/state change, NFS reload or retry of a mutation occurred.
