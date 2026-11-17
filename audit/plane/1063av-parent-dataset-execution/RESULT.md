# Live dataset execution result

The exact independently accepted 1063as parent wrapper and 1063ap dataset runtime
completed separate stage, preflight, apply and receive invocations on TrueNAS.
All four returned normal typed results whose contract, namespace and package,
source, host, boot and execution hashes were validated. No reconnect or replay
was used. Distinct short-lived apply and receive decisions were retained privately
on the NAS; the repository stores only decision/packet hashes.

Dataset-only apply returned POSTCHECK_PASS_RECEIVE_PENDING. The normal receive
returned PARENT_RECEIVED with dataset GUID 1827808907276753882 and protected
handoff SHA-256 ead10c43df029af9ec24068df957d6d543871223fd90338def1034532575bef6.
The root-private handoff is retained under the new namespace recorded in scope.json.
No acceptance was reconstructed from a prepared/status file after an exception.

The reviewed plan creates raid-z2/ra8ci-pgbackrest with 12 TiB quota/reservation,
then applies numeric uid/gid 100980 and mode 0700 via pinned descriptors. Fresh
preflight admitted 30,877,122,564,208 available bytes against the unchanged 27 TiB
threshold. Runtime postchecks and receive verify the exact dataset properties,
mount identity, ownership/mode, old stable dataset/export definitions and lineage.
An independent read-only postcheck is the next verification step.

No NFS export, service reload, CT/guest change, new credential or timer activation
occurred. Export remains WITHHELD and DB-only topology DESIGN_ONLY. This dataset
milestone does not prove backup protocol, SQL restore, retention or CI readiness.

scope.json and per-phase intent/response files retain sanitized exact bindings.
The local transport controller source is separately attributed in controller-source.json;
it is not represented as independently tested wrapper code. Raw SSH streams and
full private NAS metadata were not persisted. All protected detailed journals and
live decisions remain on the NAS. No cleanup, rollback or retry is authorized here.
