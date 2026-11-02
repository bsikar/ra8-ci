# Development service runtime contract

This Linux-only, plan-only wrapper is a bounded preparation step. It does not
provision credentials, apply a plan, migrate state, start a VM or enable a backup
timer. The existing lab and runner wrapper branches keep their previous behavior.
Service inputs never fall back to those branches, their Keychain entries, shared
credential files, ambient Vault tokens or ambient AWS credentials.

## Operator provisioning, separate from execution

Provision and independently review these identities through protected channels:

1. A dedicated development OpenBao AppRole for this service. Login is
   `auth/approle/login`; the only KV v2 data read is
   `kv/data/infra/ra8ci-service/development/proxmox`. The secret must already
   contain a nonempty `api_token` for a distinct privilege-separated Proxmox
   service token. No list, write, delete, credential-management or child-token
   permissions are needed by this wrapper. The Vault provider uses
   `skip_child_token=true`. Confirm effective policy and token lifetime permit
   the reviewed plan; do not broaden policy in response to an opaque failure.
2. A dedicated state-access identity, separate from the state administrator,
   backup reader and lab/runner writers. Review the exact bucket and
   `ra8ci-service/development.tfstate` object in the default workspace. S3 lock
   acquisition/release needs separate access to that object's `.tflock` key,
   including lock deletion. That is not authorization to delete the state or
   other keys. Independently establish the effective minimum permissions for
   OpenTofu 1.13.0 and the pinned server; this is not an executable ACL recipe.
   Preserve existing store identities and policies. Denied adjacent-object and
   administrative operations must be demonstrated before use.
3. Dedicated state/plan encryption material, at least 32 characters and generated
   with at least 256 bits of entropy. Length validation cannot prove entropy or
   uniqueness. Never reuse fixture, lab, runner, database-state or backup keys.
   Preserve the PBKDF2 metadata address `key_provider.pbkdf2.state` and the
   AES-GCM method `method.aes_gcm.state`. Independently escrow the key and prove
   recovery before any state-producing apply. Missing material must be restored
   from approved escrow, never silently regenerated.

The Proxmox token and its backing user both require independently reviewed
effective permissions limited to the service pool, approved source template,
target storage and necessary node audit/configuration. There is no grant at `/`,
VM deletion, storage administration, host networking or firewall administration.
Resolve provider privilege requirements before use; an inability to plan with
this boundary is a blocker, not permission to add broad roles. This document
does not claim an ACL has been tested on the target cluster.

Verify the endpoint is the development OpenBao instance and the AppRole, state
access and encryption material are distinct identities. The wrapper cannot
prove that an operator has not copied another identity into its input file.

## Protected input schema

Set `RA8_SERVICE_RUNTIME_CONFIG` to an absolute, caller-owned mode-0600 JSON
file outside the checkout. All ancestors must be root/caller-owned without group/other writes; no
symlink component is accepted. No default credential location is used. The
object must contain exactly these fields, with no duplicates or empty strings:

| Field | Required value |
| --- | --- |
| `openbao_address` | Reviewed development HTTPS origin, without userinfo/path/query |
| `role_id`, `secret_id` | Dedicated service AppRole login material |
| `state_passphrase` | Dedicated state/plan encryption material |
| `s3_endpoint` | Reviewed HTTPS state-store origin |
| `s3_bucket`, `s3_region` | Exact approved existing bucket and signing region |
| `s3_access_key`, `s3_secret_key` | Dedicated state-access credential pair |
| `ca_file` | Absolute caller-owned mode-0600 PEM CA bundle for S3, OpenBao and provider TLS |
| `tofu_binary` | Absolute trusted OpenTofu 1.13.0 executable, root/caller-owned and not group/other writable |
| `runtime_directory` | Existing caller-owned mode-0700 directory on private local storage outside the checkout |
| `variables` | Object of reviewed service-root variables; `{}` keeps the resource disabled |

No site values or credential examples belong in source. Provision the binary
from independently verified release artifacts; the runtime checks its reported
version, not release provenance. Install Python 3.11 or newer at
`/usr/bin/python3`. Use a trusted checkout and trusted operator account; same-UID
or root compromise is outside this filesystem boundary. Keep swap, core dumps,
process inspection and host backups within the controller's secret-handling
policy. The runtime does not export secrets to shell arguments.

Use a clean operator environment. Ambient `TF_*`, `TOFU_*`, `AWS_*`, `VAULT_*`,
`BAO_*`, `PROXMOX_*`, loader overrides, proxy/CA overrides and the shared
`RA8_TERRAFORM_CREDENTIALS`/`RA8_OPENBAO_ENV` selectors are refused, including
empty exports. Remove competing inputs rather than expecting precedence or
fallback. Bash tracing/verbose mode is refused for the service branch before
environment enumeration. Invoke the executable directly through its protected
shebang, never with ordinary `bash`, shell tracing or a sourced invocation.

The `variables` object may contain only declared inputs other than the reserved
OpenBao/encryption fields and `start_after_review`. The latter is always false.
Credential mount/path, auth path, workspace and backend key cannot be overridden.
Other variable types and resource invariants are enforced by OpenTofu. To plan
an enabled resource, supply its full reviewed topology and approvals as described
in README.md. Those inputs remain protected data, not checked-in examples.

## Invocation and saved-plan gate

With the protected file path already exported, invoke the existing entrypoint:

```sh
RA8_TOFU_ENV=ra8ci-service infra/terraform/run-with-openbao.sh validate
RA8_TOFU_ENV=ra8ci-service infra/terraform/run-with-openbao.sh plan
```

These are the complete accepted command grammars. Extra arguments, `apply`,
`destroy`, `show`, workspace commands, backend overrides and variable flags are
refused. Both operations initialize a fresh private copy of the six named files (five `.tf` files and `.terraform.lock.hcl`), with the
reviewed provider lock file read-only. Ambient CLI configuration, log switches,
proxy settings, tfvars, override files and backend caches are excluded. No
credential chain or metadata-service fallback is used. Each operation can
contact the configured backend and provider registries; planning an enabled
resource can authenticate to OpenBao and read Proxmox. Planning acquires/releases
the exact backend lock. This is not an offline execution command.

A successful plan is published as `review.tfplan` in the runtime directory,
without replacing any prior file. It is encrypted by the root's enforced state
and plan encryption configuration. All temporary working files and backend cache
are removed on success, ordinary failure or handled interruption. Children have
a five-minute timeout per invocation; child output is discarded because provider
diagnostics may contain credentials. Errors are deliberately generic. Do not
enable tracing to diagnose them; independently review inputs and permissions.
SIGKILL, power loss or filesystem errors can leave private staging directories;
inspect and remove only the abandoned owned directory after confirming no live
process uses it. No automatic stale-directory cleanup is provided.

The plan remains protected operational data even when encrypted. Keep the exact
input/root revision, provider lock and encryption material through review. An
existing `review.tfplan` blocks the next invocation until the operator archives
or removes it through the approved process. Saved-plan decryption/review and
application tooling are deliberately outside this bounded slice. Never replace
review of the exact saved plan with a new automatic plan/apply. Do not use the
generic wrapper or direct CLI as an undocumented bypass.

This development object must be explicitly reconciled with any pre-existing
state before first use. An empty object is not proof no VM exists. A different
key/workspace or production deployment requires a separately reviewed migration
and runtime contract. Production selection, escrow, backup-reader policy,
off-host recovery, monitoring and timer enablement remain gates in
`STATE_STORE.md`, `STATE_BACKUP.md` and `BACKUP_DESIGN.md` under `infra/proxmox/plane`.
Successful fixture backup/recovery does not satisfy them.

## Offline checks

Run the standard-library selftest with `python3 -B
infra/terraform/service_runtime_selftest.py --source REPO --scratch SCRATCH`.
Both arguments are existing directories. Tests use only inert fixtures under
SCRATCH; POSIX metadata and OpenTofu calls are mocked, with one real local Python
child for output suppression. Windows success is not Linux process-group,
permission, provider, encrypted-plan or live-policy acceptance. Run the full
Linux repository checks and actual pinned-tool validation in the coordinator's
isolated checkout before provisioning. No test runs an infrastructure apply.
The suite also verifies that the shell checker accepts the exact service guard,
rejects its removal, and that the shared lab/runner body remains unchanged.
