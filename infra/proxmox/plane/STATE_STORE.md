# State-store deployment contract

This document covers the RA8FW-1063b candidate only. It does not record a live
installation, a successful deployment, or completion of RA8FW-1063. The existing
state service must be preserved until the coordinator reviews and installs a
validated candidate. Historical bootstrap scripts are not convergence tools.

## Inputs and boundaries

Site data is runtime-only: endpoint, bucket, region, CA trust, configuration and
data paths, inventory identity, network destinations, credential references and
all credentials come from protected operator input. Do not commit these values
in inventories, examples, generated units, test fixtures or logs. A template
endpoint such as `https://state.example.invalid:9000` is documentation only and
cannot be used as a live default. Supply the actual endpoint explicitly.

Keep separate credentials for administrative bucket setup and bucket-scoped
OpenTofu access. Ordinary convergence must retain existing credentials; malformed
configuration and failed secret-store reads are errors, not permission to create
new keys. Credential rotation, provider migration and old-data removal require
separate reviewed procedures. Never remove an old store during convergence.

An operator may separately provision one `backup-plane` identity. Convergence
preserves it only when its credentials are distinct from both existing roles
and its policy contains bucket-scoped `List` plus a sorted, unique selection of
exact `.tfstate` object `Read` grants. Wildcards, writes, administration, foreign
buckets, traversal and probe/lock keys are rejected. Bucket listing can expose
neighbouring key metadata; object reads remain restricted to the selected keys.
Ordinary convergence neither creates this role nor rotates its keys. Any other
additional identity still requires explicit policy migration.

The pinned 4.50 server's legacy `Identity.CanDo` matcher does not authorize
literal object-path grants: its non-wildcard branch compares bucket grants
only. A valid configuration therefore does not prove that an exact object can
be read. This was reproduced with an authenticated version listing succeeding
and the selected version GET returning `AccessDenied`. See the
[pinned authorization implementation](https://github.com/seaweedfs/seaweedfs/blob/ec8f9793502c59ce3381cc4151bfc0806afd92e8/weed/s3api/auth_credentials.go).

Provision a separately reviewed bucket-policy Allow for the reader's exact
principal ARN, `s3:GetObject` and `s3:GetObjectVersion`, and each exact selected
object ARN. Read and preserve any existing bucket policy before changing it;
never replace an unrelated policy or add wildcard principals/resources. The
legacy role remains restricted as above. Do not work around this server behavior
by granting whole-bucket Read. Bucket-policy management is outside ordinary
service convergence. Read back the effective policy and prove selected-version
GET success together with neighbouring-object, PUT and DELETE denial before
enabling backups. Repeat those checks after policy changes or server upgrades.

The candidate pins SeaweedFS 4.50 for Linux amd64. The release archive digest is
`8fc88061421a74d1cd486d1cd9dc5874d6495f9ed17fed8fa677bb16bd195b07`,
from the official release API's `linux_amd64.tar.gz` asset metadata at
<https://api.github.com/repos/seaweedfs/seaweedfs/releases/tags/4.50>.
The coordinator supplied this provenance; this documentation task did not
redownload or independently hash the archive. Installed-binary observations are
separate evidence and do not replace archive checksum verification. Installation
must reject a mismatch before replacing an executable. OpenTofu remains pinned
to 1.13.0. The coordinator independently retrieved official release metadata at
<https://api.github.com/repos/opentofu/opentofu/releases/tags/v1.13.0>, downloaded
`tofu_1.13.0_linux_amd64.zip` from that release, and verified archive SHA-256
`ad494034a03aaa66d93fc1c2c164d01bedf21b44cfb8b616182cb69424a67672`.
The extracted executable SHA-256 was
`1d57b45894d3b646811dccd9837eb8f4cd22b37186c5a241aad0263660582770`,
matching the installed/candidate pin. This supplies an official artifact-to-binary
verification chain; it is coordinator evidence, not a download performed by this
documentation task.

The S3 listener stays on loopback behind stunnel and a CA-verified HTTPS
endpoint. Provision and validate TLS material separately; this slice does not
issue certificates or change routing/firewall policy. The unprivileged service
identity needs read access to its restrictive credential configuration and write
access only to reviewed data/log directories. Repair ownership and permissions
also when file content is unchanged. Reject unsafe paths and symlink targets.

## Manual installation and verification sequence

The following sequence is an operator contract, not a shell script. Exact CLI
options and runtime configuration schema must be checked against the reviewed
candidate before installation. Do not infer a supported command from this text.

The reviewed state CLI contract is `install-binary --archive PATH` or
`install-binary --binary PATH`, and `check` or `converge` with exactly one of
`--credentials-file PATH` and `--openbao-path PATH`. `PATH` is a placeholder,
not a literal installation value. There is no automatic download. The protected
JSON input requires all seven fields: `admin_access_key`, `admin_secret_key`,
`access_key`, `secret_key`, `bucket`, `region`, `endpoint`. File input must be
owned by the executing identity and mode 0600. Never put field values in argv.
The CLI uses standard installation paths; programmatic path overrides belong to
the reviewed `StatePaths` interface. Review the final CLI help before use.

The service credential configuration is root-owned, group-readable only by the
service group (0640), below a root-owned service-group directory (0750). Data
and logs are service-owned mode 0700. These are generated service files, distinct
from the mode-0600 operator JSON input. Create the service user/group before
setting ownership. The service unit must match the generated configuration.

Probes are explicit Python entry points `run_s3_probe` and `run_tofu_probe` in
`ra8ci_plane_probes.py`; this text supplies no unverified probe CLI invocation.
Use only a reviewed operator wrapper that supplies protected credential objects,
CA trust and the pinned executable. Offline tests must never call live probes.
1. Review the complete candidate diff, manifest and offline results in an isolated
   validation checkout. Run repository checks on the required Linux environment.
   Review binary provenance and the rendered service unit before copying files.
2. Pin the intended state container and controller identities out of band. Record
   current service status, installed executable/version, unit, configuration and
   ownership without printing credentials. Preserve protected rollback copies of
   the current executable, configuration, unit and TLS references. Establish a
   consistent recoverable copy of the state data before a maintenance change.
3. Stage the verified archive and protected runtime inputs. Resolve existing
   credentials without exposing them in arguments or logs. Confirm the existing
   bucket, CA and HTTPS endpoint are the intended ones. A secret-store outage or
   an unreadable existing file stops the operation.
4. Install the reviewed management files and verified executable. Converge the
   service user/group, safe directories, restrictive configuration and unit.
   Reload systemd when its unit changes; restart only for a relevant change or
   to start an inactive service. Wait for actual bounded S3 readiness. A running
   process alone is insufficient.
5. Explicitly opt in to S3 checks in a maintenance window. These mutate the
   selected bucket's versioning setting and create disposable objects. Read back
   versioning as Enabled; prove access to the selected bucket and denial for a
   different bucket. A signed explicit empty query `?versioning=` is required
   for the observed curl request form. Assert conditional PUT returns 200 then
   412 on the same unique probe object. Do not touch unrelated objects.
6. Separately opt in to the OpenTofu remote-backend probe. It creates only
   `terraform_data`, uses a unique state key and enforced client-side AES-GCM
   state encryption, and uses the pinned OpenTofu 1.13.0 binary. It must prove an
   asynchronously running holder owns a lock, reject a contender specifically
   for lock acquisition, require holder success, then prove release with a
   successful subsequent plan. Contender success, an unrelated error, timeout
   or holder failure fails the probe. A sequential apply/plan is insufficient.
7. Inspect the raw S3 payload for a complete encrypted envelope with no plaintext
   resources. Require successful destroy and asserted cleanup results. Record
   only redacted assertion outcomes, unique probe ownership identifiers and any
   remaining cleanup work. Keep the controller's secret inputs out of reports.

Ordinary convergence must not automatically invoke mutating probes. Probe
success says nothing about durable deployment-state key escrow or off-host
recovery. The temporary probe passphrase is disposable and must never become a
production backend encryption key.

## Failure, interruption and rollback

On a failed assertion, stop and preserve diagnostics with secret-bearing command
output removed. Terminate and reap only children started by the current probe.
Never force-unlock or delete a lock owned by another run. If interrupted, record
its unique probe key and inspect lock ownership before resuming cleanup. Listing
and deleting versions must be confined to that exact owned state key. Never
manually delete lock objects; historical lock versions may remain after normal
OpenTofu release and must be reported separately. A delete marker is not removal
of historical versions;
report retained versions if complete enumeration/removal is unsupported.

Rollback is manual. Quiesce authorized backend writers, then stop the affected
service before restoring the preserved executable, unit and configuration with
their original ownership/modes. Restore compatible prior TLS references only if
needed. Reload the unit and repeat bounded readiness plus reviewed S3 checks.
Do not reset bucket versioning, regenerate keys, delete data directories or run
an old bootstrap script as rollback. Service rollback is not a data restore:
on-disk format compatibility and recovery-point selection must be reviewed
before replacing data; preserve the failed state for investigation. Resume
writers only after the selected backend is verified and lock ownership is clear.

## Remaining deployment gates

[BACKUP_DESIGN.md](BACKUP_DESIGN.md) defines the proposed backup reconciliation.
Nightly encrypted off-host copies, durable state-key escrow and an isolated
restore drill remain pending. Dedicated plane credentials, template/VM
provisioning, guest bootstrap, database restore evidence and board acceptance
also remain outside this candidate. No candidate test waives these gates.
