# BenchCI

BenchCI is the Go engine for CI job control, runner orchestration, and board leasing.

Build from the module directory with an external task catalog.

```sh
cd tools/ra8ci
go build -trimpath -tags externalcatalog -o benchci .
RA8CI_CATALOG_FILE=/absolute/path/tasks.json RA8CI_CATALOG_SHA256="$catalog_digest" ./benchci tasks --digest
```

Use the SHA-256 of the manifest's canonical JSON as the pin. Supply the same manifest and pin to the server, workers, and operator commands. The staleness reporter takes an explicit pin inventory through `--inventory`.

This snapshot contains the production Go source and database migrations. The RA8 integration checkout supplies the firmware task definitions and the Proxmox lab scripts required by the integrated GitHub listener and guest teardown commands.
