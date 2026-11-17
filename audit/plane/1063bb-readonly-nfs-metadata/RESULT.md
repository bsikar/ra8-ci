# Installed NFS read-only metadata

One read-only SSH observation completed; no export, service or filesystem write.
All eight installed middleware/template hashes match the preserved TS-25.04.0
primary sources. NFS service query reports RUNNING; systemd reports active/exited,
oneshot, reloadable, Result=success and ReloadResult=success. Its ExecReload
contains exportfs -r and status=0. These are pre-existing status observations,
not evidence of a reload executed by this work. NFSv3 and v4 are enabled; kernel
versions include 4.1/4.2, twelve nfsd threads and three client records.

Client info exposes fixed identity/status/callback/implementation fields and the
volatile seconds-from-last-renew field. No private client values were persisted.
Unit files, config and kernel export table are bound by hashes. Full source,
parsed sanitized results and one transport return code are retained in result.json.
Raw SSH streams were discarded.

The preserved installed service mixin regenerates rc configuration and invokes
reload only when the service is running. The NFS SimpleService uses systemd Reload;
its before/after reload hooks inherit no-op implementations. The generic service
reload return checks running state, which alone cannot prove exportfs or shared
client continuity. A future adapter must check reload result/command completion,
new kernel export presence, preserved old definitions and service/client identity,
not merely an active unit. Middleware inserts the export datastore row before
reload, so partial failure must remain UNKNOWN without a create retry.

Development-hours timing is user-confirmed. The export transaction/adapter and
parent handoff still need implementation and independent review. Export remains
WITHHELD; no operation authority or zero-disruption guarantee is created here.
