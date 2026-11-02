# Service import and drift-audit runtime

The existing shell wrapper remains validate/plan only. The additional Linux
coordinator entrypoint is `infra/terraform/service_import.py`, with exactly one
argument, `import`. It writes state through OpenTofu CLI Import+Read. There is
no apply entrypoint, saved-plan executor, automatic retry, overwrite, state
migration, resource creation or VM startup path. Plans are drift-audit artifacts
and cannot authorize configuration changes.

## Protected configuration and identities

`RA8_SERVICE_RUNTIME_CONFIG` selects an absolute caller-owned mode-0600 JSON
file outside the checkout. Every ancestor must be root/caller-owned with no
group/other write access. No symlink component, duplicate field, nonfinite JSON,
empty required string or undeclared variable is accepted. The config has exactly
these fields, shared with the existing service runtime:

| Field | Meaning |
| --- | --- |
| openbao_address | Development HTTPS origin, no userinfo/path/query |
| role_id, secret_id | Dedicated service AppRole login material |
| state_passphrase | Dedicated encryption key, at least 32 characters |
| s3_endpoint | Reviewed HTTPS state-store origin |
| s3_bucket, s3_region | Dedicated existing bucket and signing region |
| s3_access_key, s3_secret_key | Dedicated backend credential pair |
| ca_file | Absolute caller-owned mode-0600 CA bundle for all TLS |
| tofu_binary | Trusted protected OpenTofu 1.13.0 binary |
| runtime_directory | Existing caller-owned mode-0700 private local directory outside checkout |
| variables | Reviewed root inputs and full service topology |

Generate encryption material with at least 256 bits of entropy. Length cannot
prove entropy. Escrow it independently and prove actual recovery before this
state-producing operation. Missing keys are restored from escrow, never
regenerated. PBKDF2 address `key_provider.pbkdf2.state` and AES-GCM method
`method.aes_gcm.state` remain unchanged, with state/plan encryption enforced.

Supply `service_enabled=true`, vm_id 9100, template_vm_id 9101, exact node/name,
pool, datastores, private bridge, IP/gateway/DNS, admin SSH keys and explicit
network/off-VM-backup approvals. Default disk sizes are 32/250 GiB, CPU 4 and
memory 16384 MiB unless explicitly supplied. Raw live geometry must match.
OpenBao and encryption variables and `start_after_review` are reserved. The
runtime always injects start_after_review=false. Trusted Python performs one
AppRole login at `auth/approle/login` and reads exactly
`kv/data/infra/ra8ci-service/development/proxmox` through verified HTTPS. It never
reads lab/runner credentials or calls token lookup/renew/revoke endpoints.

The AppRole policy remains exact-KV-read only, without the default policy.
The returned Proxmox identity must be `ra8ci-service@pve!development` and match
the protected import witness. Python reuses that same token for physical audit
and the CLI import; one login is consumed. The plan runtime also resolves once,
after initialization and validation. OpenTofu receives only the sensitive,
`ephemeral=true` `proxmox_api_token` variable, immediately before plan/import.
Role ID, SecretID and Bao login token never enter the child environment or generated
Terraform files. The existing protected runtime config retains AppRole inputs.
The service root no longer uses the Vault provider, which requires self-token
introspection unavailable to this role. Existing lab/runner roots are unchanged.
The independently provisioned login tokens must be short-lived. No credential
provisioning or policy expansion occurs. The backing user and privsep token
both have only VM.Audit on /vms/9100. The audit token cannot independently prove
pool membership, global collisions or its absence of inherited grants, so these
are mandatory independent coordinator evidence, not assertions from that token.

Backend selection is fixed to default workspace and
`ra8ci-service/development.tfstate`, with path-style S3, CA verification and
native `.tflock` locking. The dedicated backend identity needs effective exact
object HEAD/GET/PUT and exact lock acquisition/release permissions, never state
deletion or adjacent-object/administrative authority. The controller must have
already demonstrated denied neighboring writes/reads and effective policy.
Pinned S3 initialization also lists workspace prefix `env:/` on the selected
bucket. Review that existing backend policy compatibility independently; the
runtime never broadens policy to fix a denial. No ACL, token, KV or backend
provisioning is performed by this runtime.

## Independent protected attestation

`RA8_SERVICE_IMPORT_ATTESTATION` selects an absolute root-owned mode-0600 JSON
outside checkout, with the same protected ancestor/symlink checks. This is a
root coordinator execution boundary: an unprivileged caller cannot read this
file and must not relax its mode. Caller-owned matching JSON is insufficient.
Run through the trusted coordinator account with access to the protected file;
do not make the program setuid or introduce a general privileged service.
Root/same-UID compromise is outside this boundary.

The coordinator must independently inspect the complete fresh config/status,
pool membership and cluster/volume/state inventory using its own read authority.
Verify only one matching VM, exact node/name/ID/pool, both exact owned volume
IDs, cloud-init identity, no disk shared/reused by another guest and no other
state/workspace/address already tracking this physical identity. Check versioned
backend history and delete markers too; apparent current absence cannot authorize
starting a second lineage over undisclosed history. Check backing
user/token effective privilege separation and all inherited authority. Preserve
the inventory and successful escrow recovery evidence privately. The runtime
reads no broad inventory with the plane token and cannot manufacture this proof.

Freeze VM/topology changes and exclude all other backend writers for the whole
bounded operation. This external exclusive window is required: S3 HEAD and CLI
import are separate operations, and HEAD alone cannot prevent a remote writer
race. Same-controller invocations additionally serialize on a stable private
`state-import.lock` inode. OpenTofu uses its native backend lock with zero wait.
Do not unlink this guard while any invocation is running. The runtime never
disables locking or force-unlocks a backend. An issuer unable to establish the
exclusive window must not issue an attestation.

The witness contains exactly these top-level fields (see the selftest for an
entirely inert complete object):

| Field | Required content |
| --- | --- |
| contract, operation | `ra8ci-state-import-v1`, `import` |
| address, workspace, state_key | Exact control[0] resource, `default`, dedicated key above |
| issued_at, expires_at | Integer Unix seconds; current time between them, interval <=300 seconds |
| config_sha256 | Canonical SHA256 of the entire protected runtime config |
| root_sha256 | Canonical SHA256 of map: six root filenames to their byte SHA256 |
| binary_sha256 | Independently verified pinned CLI byte SHA256 |
| key_sha256 | SHA256 of the exact escrow-verified passphrase UTF-8 bytes |
| escrow_recovery_sha256, inventory_sha256 | SHA256 identifiers of protected recovery and independent inventory evidence |
| escrow_verified, state_absent, collision_free | Literal true, following actual independent checks |
| exclusive_window | Exactly until, state_key, no_other_writers, vm_frozen; latter two true; until >= expires_at+300 |
| identity | Exactly node, vmid, name, pool, scsi0, scsi1, ide2; exact physical owned volume IDs |
| raw_config | Complete unmodified independently observed Proxmox config object including digest |
| token_identity | Exact nonsecret `USER@REALM!TOKEN` identity, without secret suffix |
| authority | Exactly user/token objects with path `/vms/9100`, privileges `["VM.Audit"]`, inherited false, plus privsep true |

Canonical JSON uses sorted keys, compact separators `,`/`:`, JSON default ASCII
escaping, finite values only, then UTF-8 SHA256, as `service_import.digest`.
Root filenames are main.tf, provider.tf, variables.tf, versions.tf, outputs.tf
and .terraform.lock.hcl. Review/approve those exact bytes before witness issue.
Do not include credential values in evidence reports or console output. The
witness is protected topology and contains key/config fingerprints, not secrets.
Root ownership authenticates the coordinator issuer. The program cannot prove
the issuer performed the claimed external inventory, escrow or exclusive window.

## Exact operation and failure semantics

From a trusted installed checkout, with both protected paths already exported:

```sh
/usr/bin/python3 -B -E -s infra/terraform/service_import.py import
```

The `-E -s` startup flags ignore Python environment/user-site injection. Use a
trusted system Python 3.11+ and trusted source/binaries. Do not shell-trace this
invocation. Ambient TF_/TOFU_/AWS_/VAULT_/BAO_/PROXMOX_, loader, proxy, CA and
shared credential selectors are refused, even empty. No extra CLI arguments,
alternate resource ID/address, backend override, workspace or state path are
accepted. The import ID is topology, not a credential, but output is discarded.
Secrets reach fixed child processes via environment, never argv or diagnostics.
Keep process inspection, core dumps, swap and backups within controller policy.

The runtime checks source/binary/CA/input paths and witness bindings, then copies
only the six reviewed root files into a private stage. It verifies CLI version,
initializes the fixed encrypted backend with readonly provider lock, validates,
checks authenticated exact-key S3 HEAD absence, reads exact NODE/9100 config and
status with the witnessed audit identity, compares the complete config and
physical invariants, rechecks witness freshness and HEAD absence, then invokes:

```text
tofu import -input=false -no-color -lock-timeout=0s proxmox_virtual_environment_vm.control[0] NODE/9100
```

HEAD 200 (even empty state), 403, redirect, timeout and every unknown result
refuse before import. Only authenticated 404 under the independently verified
backend policy establishes absence. The native import additionally rejects an
already-managed address. No state push/rm/mv or editing is available. The pinned
provider Import handler sets node/id, then Read performs cluster discovery and
exact VM config/status GETs. Raw attachments prevent storage-content reads.
Production TLS is verified; redirects in preflight never forward credentials.

Every CLI child has the existing five-minute timeout, suppressed diagnostics
and full process-group cleanup. Private staging/backend caches are removed on
success, failure or handled interruption. Existing proven cleanup code is
reused. SIGKILL/power loss/filesystem errors still require an operator to inspect
abandoned owned private directories. No automatic stale cleanup is attempted.

Import mutates state. A child error can leave encrypted partial state, even
when no provider update was attempted. Never retry automatically: read/reconcile
through the approved recovery process. A second invocation refuses any state
object. Preserve history; no automatic overwrite/adoption or repair is implied.

After success, use the unchanged validate/plan wrapper for protected encrypted
drift audit. Known boot_order/on_boot and operation-default omissions report
`update`, never zero-change acceptance. Do not execute that plan. Startup,
network connection, configuration management, production recovery and backup
enablement remain independently unauthorized by this state-tracking contract.

## Review checks

Run `python3 -B infra/terraform/service_import_selftest.py --source REPO --scratch
PRIVATE_SCRATCH` normally and with `-O`. Source is the review checkout. These are
standard-library inert tests with POSIX metadata/process and network boundaries
mocked, suitable on Windows. The candidate's separate prove_import.py uses the
actual fixed CLI/provider against loopback TLS and local inert encrypted state,
capturing every request, key refusals and honest plan drift. It changes only its
fixture backend/provider credential wiring. No production backend or live VM is
used. Full Linux checks and deployment-specific effective policy/read acceptance
remain coordinator gates. Reuse established OS cleanup evidence for the
unchanged service_runtime.run_child and TemporaryDirectory implementation.
