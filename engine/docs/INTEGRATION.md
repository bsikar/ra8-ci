# Integrating a new project with BenchCI

This is the integration contract: what a new project must supply so the
BenchCI engine can dispatch its work. The RA8 integration is the worked
instance; everything below is reproducible from this document and the
`examples/integration/` files alone.

## 1. A task catalog and its digest

The engine dispatches only reviewed work, and the reviewed work is a task
catalog: a JSON document with `schema_version: 1` and a `tasks` array. Each
task carries:

- identity and routing: `name`, `version`, `tier`, `scope`, `os`,
  `capabilities`, `args_schema` (positional and flag names the task accepts);
- bounds: `deadline_seconds`, `retry.max_attempts`, `resource_hints`;
- `board_policy` (how the task may touch hardware boards; `none` for pure
  software tasks);
- `steps`, an ordered argv list. Each step names `program` and literal
  `args`; nothing is passed to a shell for evaluation;
- optional `hil` for hardware-in-the-loop tasks, which bind a board ID,
  board model, manifest path and the declared handoff bounds.

The catalog is pinned by the SHA-256 of its canonical JSON (sorted object
keys, no whitespace). The worker loads it through two environment variables:
`BENCHCI_CATALOG_FILE` (an absolute path) and `BENCHCI_CATALOG_SHA256` (the
pinned digest). The `BENCHCI_` names are primary; the pre-rename `RA8CI_`
spellings are accepted as aliases everywhere.

Steps dispatch through reviewed doors only:

- a `bash` step dispatches a reviewed `.sh` script path as its first
  argument, a script the checkout actually ships;
- a `zig` step dispatches one of the reviewed build steps (`abi`, `arm`,
  `parity`, `shapes`, `test`, `test-c`, `test-zig`, `txm-module-check`);
- `ra8ci:*` steps dispatch engine tools.

Anything else is refused when the catalog is read, before a runner is
involved. The example catalog's single task runs `zig build test` for this
reason.

## 2. A deployment file

Board access is deny-by-default, and the deployment file is the only door.
It is a versioned YAML document named by the `DEPLOYMENT_FILE` environment
variable:

```yaml
version: 1
board_repositories:
  lab-board-01: acme/widget-ci
targets: {}
```

- `version` must be 1 and `board_repositories` must be present. A file
  without either is refused.
- `board_repositories` maps a board ID (`[A-Za-z0-9._-]{1,128}`) to the
  `owner/repo` grant allowed to reach it.
- `targets` optionally profiles a board with its `emulator_target` and
  `probe_serial`.
- Unknown keys are refused; the file must be a single YAML document of at
  most 64 KiB.

The deny-by-default contract, held by tests in
`internal/server/board_authorization_deny_by_default_test.go`:

- an unset deployment file grants nothing: board dispatch stays closed;
- a board omitted from `board_repositories` is denied (404 `denied`)
  without ever reaching the store, and the denial is audited;
- a mapped board is authorized against its own repository grant;
- an explicit empty `board_repositories: {}` map is valid and denies every
  board.

## Worker source approvals

Set the optional worker_source_commits map in the private deployment YAML
when workers serve independently reviewed revisions from multiple repositories:

~~~yaml
version: 1
board_repositories: {}
worker_source_commits:
  example/firmware:
    - "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  example/emulator:
    - "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
~~~

Each key must match the exact owner/repository in the run and agent grant.
Each value lists exact lowercase commit SHAs reviewed for that repository.
Both ordinary and reservation-bound worker claims use this policy. It does not
replace repository grants, the reviewed catalog, or snapshot verification.
When omitted, the existing global RA8CI_AGENT_TRUSTED_COMMIT pin still applies.
An explicit empty map disables worker claims even when the legacy pin is set.
Board agents continue to use the separately enforced board repository bindings
and the existing commit pin.

## 3. The serving environment

The server (`serve`) requires: `RA8CI_DATABASE_URL`, `RA8CI_TLS_CERT`,
`RA8CI_TLS_KEY`, `RA8CI_CLIENT_CA`, `RA8CI_LISTEN_ADDR`, and
`RA8CI_TERRAFORM_STATE_KEY_FILE`, plus `DEPLOYMENT_FILE` for the grant map
above. Peers authenticate with client certificates signed by the client CA.

## 4. Lab scripts

The lab side is the worker and board tooling the repository ships as CLIs:
the runner agent (`agent`), the board agent and its lease flow
(`board-agent`, `board`, `board-free`), the HIL sign/verify pair
(`hil-sign-neutral`, `hil-verify`), and the run submission path (`run`).
A new project brings its own build scripts; the engine, the grant map and
the catalog are the integration surface.

## 5. A provider adapter, if needed

Runners are provisioned and scaled through the terraform path
(`internal/provision` provider trust and terraform runner; runner lifecycle
in `internal/scaler`). A project whose runners are already standing needs no
new adapter; it needs the serving environment and the catalog.

## 6. Worked minimal example

`examples/integration/` holds the smallest complete pair:

- `catalog.json`: one task, `self-check`, running `zig build test`;
- `deployment.yml`: one board grant.

Pin the digest and validate:

```console
$ BENCHCI_CATALOG_FILE=$PWD/examples/integration/catalog.json \
  BENCHCI_CATALOG_SHA256=6bf281f8c104bbc2e26b90e70a14cbd019511189353775edfedc8957097c01b4 \
  benchci tasks --digest
```

The engine re-canonicalizes the catalog, checks the SHA-256, and refuses a
mismatch or an unreviewed step before dispatching anything. The deployment
file loads through `LoadDeployment`; its grant map drives board access.

## Publishing checks from completed runs

Send {"run_id":"<BenchCI run ID>"} to benchci github publish-check-run.
Set the normal operator mTLS and GitHub publisher configuration for the
same repository. The publisher reads the run over mTLS and requires a
terminal run from that repository using the current catalog digest. It uses
the run's commit and stored outcomes for tasks covered by the configured
correspondence. Existing authoritative and shadow check names stay stable.
The command also supports the existing explicit-outcome input for upstream
systems that supply their own evidence.

## Isolating one-shot Linux reservations

On a Linux worker image with Bubblewrap installed at /usr/bin/bwrap,
set BENCHCI_AGENT_ISOLATE_RESERVATION=1 for the reservation agent.
The task sees its checkout at /workspace, the image's system tool directories,
and a scratch directory. It starts with a clean environment and a private
network namespace. Install required offline tools in the image and place
the worker TLS key outside all task mounts. The worker refuses a key path
inside a mounted directory. For a writable task, provision a running Linux VM and enroll its worker
certificate for the exact reservation. Set isolated_worktree to JSON true
in that agent's reviewed database capabilities and enable isolation when
launching the one-shot worker. Bind exactly one catalog task with
benchci run submit --idempotency-key KEY --reservation ID TASK.
The catalog and source approvals still apply. Ordinary workers can claim
read-only tasks only.

Set BENCHCI_AGENT_TOOLCHAIN_DIR to an absolute, dedicated directory
containing the reviewed offline toolchain and a bin directory if those
tools are outside the image's system directories. BenchCI mounts it
read-only at /opt/benchci-tools and adds its bin directory to PATH.
Keep the worker identity and other credentials outside that directory.
