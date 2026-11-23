# BenchCI

BenchCI runs reviewed CI tasks, manages job attempts, and coordinates access to
shared test hardware. The Go module, CLI, and database migrations live at the
repository root.

## Build

Use the Go version specified in `go.mod`. From the checkout, run:

```sh
go build -trimpath -o benchci .
go test ./...
```

Set `RA8CI_CATALOG_FILE` to the absolute path of a reviewed task manifest and
`RA8CI_CATALOG_SHA256` to the SHA-256 of its canonical JSON. Supply the same
manifest and pin to the server, workers, and operator commands.

```sh
export RA8CI_CATALOG_FILE=/absolute/path/tasks.json
export RA8CI_CATALOG_SHA256="$catalog_digest"
./benchci tasks --json
```

Set `BENCHCI_CHECKOUT` to the absolute path of the Git checkout you want to
run or submit tasks against. Set `RA8CI_REPOSITORY` to its owner and repository name
when you need verified local results or server dispatch.

The server reads board-to-repository bindings from the optional YAML file named
in `RA8CI_DEPLOYMENT_FILE`. The staleness report accepts a pin inventory through
`--inventory`.

The current GitHub ephemeral-runner listener and reaper use the RA8 Proxmox
adapter. The controller configuration's `repository_root` points to the
integration checkout that supplies the OpenTofu environment and lab scripts.
The RA8 integration also supplies its firmware task catalog and private fleet
configuration.
