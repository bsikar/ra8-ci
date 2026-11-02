# Persistent ra8ci state tracking

This root records the separately bootstrapped VM 9100 and audits drift. It has
no authorization for ongoing configuration apply. Creation, template/image
preparation, startup, guest bootstrap and backup enablement belong to separate
coordinator procedures. The plane backing user and privilege-separated token
remain VM.Audit only on exact `/vms/9100`, with no inherited extra privileges.
Do not grant VM.Allocate, VM.Config.Disk or other mutation privileges.

The management resource has no clone or pool assignment. Clone provenance is
not returned by Read and would force replacement. Pool membership is verified
through the independent coordinator witness. Both existing scsi0/scsi1 disks
are explicit, distinct and raw, with backup enabled. scsi1 is at least 250 GiB
and has serial RA8CIDATA. Bootstrap must retain `format=raw` on both live
attachments so refresh needs no privileged storage-content query. Preserve the
boot disk and ide2 cloud-init attachment. The VM remains stopped, onboot false,
protected, firewalled and disconnected. Disabled agent defaults match bootstrap
`enabled=0,type=virtio`, with keyboard `en-us`.

The separate [import runtime](RUNTIME.md) uses standalone CLI Import+Read to
write encrypted state for exactly `proxmox_virtual_environment_vm.control[0]`.
It requires explicit operation `import`, root-issued external identity/topology
and collision evidence, escrow recovery attestation and verified empty backend.
It never invokes provider update apply. A missing state is not permission to
create a VM, adopt another identity, replace existing state or repair history.
Any populated state object, including an empty-resource state, is a refusal.

Import success is state tracking acceptance only. OpenTofu 1.13.0 and pinned
bpg/proxmox 0.83.2 omit boot/onboot and operation defaults on import. A subsequent
plan honestly reports `update` for these known differences. Keep that plan
non-executable. No zero-change, completed configuration adoption or readiness
to apply is claimed. Unexpected drift needs investigation, never action
rewriting, ignore_changes, state edits or a privilege increase.

The existing `RA8_TOFU_ENV=ra8ci-service` wrapper still supports only validate
and encrypted saved-plan audit. Its lab/runner behavior is unchanged. Do not
use a direct CLI apply, generic wrapper, alternate workspace or alternate key
as a bypass. Future configuration management would require a new explicit
reviewed contract. Dedicated production state selection, recovery/escrow,
backup-reader policy, monitoring and timer enablement remain separate gates in
the state-store and backup documentation under `infra/proxmox/plane`.
