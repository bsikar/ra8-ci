# Installed NFS probe proposal

UNAPPLIED read-only evidence library and inert shared-reload postcondition
verifier. This package contains no export transaction, staging, service action,
operation authority, retry or cleanup CLI. Independent review and installed
compatibility testing precede its use by a later export transaction package.

The probe checks eight relevant installed middleware/template source hashes and
the complete observed NFS unit/drop-in set. It records systemctl/exportfs binary
hashes, actual unit result/reload fields, service/config identity, nfsd worker PIDs
and start ticks, client identity/status and the active exportfs table. Only the
observed client renewal-age field is omitted from identity comparison. Full
evidence remains root-private; callers publish only sanitized hashes/counts.

Current enabled middleware definitions must match the active table, with numeric
IP/network or anonymous clients, SYS security, supported global settings, matching
read/write policy and resolved numeric mappings. Stale names, unmatched tables,
DNS/netgroups, locked shares and unsupported profiles refuse before a future
operation. This policy does not change existing NAS settings to make them pass.
Existing export backing directory identity/mode/ownership/mount flags are retained.

Installed exports.mako can delete exports.d entries, disable dataset sharenfs
and adjust immutability during generation. The probe requires the directory to
already exist, be completely empty (including hidden entries) and immutable;
it never repairs that state. The existing service mixin also regenerates rc/NFS
configuration and updates NFS alerts as part of normal middleware creation.

An active oneshot is insufficient for completion. Postconditions require a new
successful completed exportfs -r action, unchanged invocation/worker/binary/config
identity, preserved existing client records/backing identities, and every old
active export record unchanged as a multiset. Exactly one target record is added,
for 10.0.10.2 with SYS, rw, secure, root_squash and no_all_squash, without conflicting
options. New unrelated clients are allowed; lost or changed existing clients fail.
Both observations must remain fresh through final hashing/comparison admission.
An unexecuted previous reload is allowed before the change, never as completion.

These checks establish bounded observed configuration/transport continuity. They
do not prove every application's I/O, zero disruption, actual new-share protocol
access or workload durability. The later parent must separately prove the new
share from PVE, retain exact current dataset qualification and NFS impact/authority,
execute once, and capture only normal returned results. Partial API failure after
datastore insertion stays UNKNOWN; no create retry or automatic rollback follows.

Author verification covers seventeen portable adverse-model tests and one actual
Linux/root protected-read fixture (Windows explicitly skips it). The model checks
never query NAS. Run isolated bytecode-free Python, normal and optimized; Linux
uses private mount/network namespaces. No actual reload is part of this suite.
The relevant installed source hashes are not a certification of all middleware
dependencies or NAS workload behavior. Export remains WITHHELD, topology DESIGN_ONLY.
