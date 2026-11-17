# Separate bounded read-only diagnostic

The original AW observation remains UNKNOWN. This is a new diagnostic scope,
not a retry or replay of dataset staging/apply/receive. One read-only host contact
is allowed after independent inspection of the collector. No writes, Context,
adapter operations, service/export change, cleanup, credentials or further retry.

The collector retains the received handoff/public hash gates and fresh AP
metadata/predecessor checks, adding a fixed checkpoint name before each stage.
Exception messages may be published only if equal to a literal require-message
from the hash-pinned public AP source or the collector's fixed public message.
All other exception text is suppressed. Full metadata/handoff stays remote.

Reviewer must verify AP/AR/AS/AT/AV and AW original archive, inspect source and
exercise inert PASS/UNKNOWN/no-private-text controls before a single bounded SSH
invocation with the same strict host-key/-I/-B protections. Author any driver
only in the OS temporary directory, retain exact source as JSON. No .py helpers
in the report. All local sources/evidence must remain unchanged. Seal the final
report and classify exactly; no inference beyond observed stages/checks.
