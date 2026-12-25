# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Explicit state-only import. Linux coordinator boundary, no provider apply."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import signal
import ssl
import stat
import sys
import tempfile
import time
from http import HTTPStatus
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

import service_runtime as runtime

require = runtime.require
ADDRESS = "proxmox_virtual_environment_vm.control[0]"
ROOT_FILES = (
    "main.tf",
    "provider.tf",
    "variables.tf",
    "versions.tf",
    "outputs.tf",
    ".terraform.lock.hcl",
)
MAX_WITNESS = 262144
TTL = 300
PRIVATE_MODE = 0o600
VM_ID = 9100
TEMPLATE_ID = 9101
MIN_DATA_GIB = 250
PAIR_LENGTH = 2


def digest(value: object) -> str:
    """Canonical binding, including every field rather than selected fragments."""
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def root_digest(root: Path) -> str:
    """Bind all six reviewed module and dependency lock files."""
    return digest(
        {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in ROOT_FILES}
    )


def validate_topology(v: dict) -> None:
    """Import cannot rely on apply-time lifecycle preconditions for these gates."""
    require(
        isinstance(v["vm_name"], str)
        and re.fullmatch(r"ra8ci-[a-z0-9-]+", v["vm_name"]) is not None,
        "service name rejected",
    )
    for name in ("pool_id", "boot_datastore_id", "data_datastore_id"):
        require(
            isinstance(v[name], str)
            and bool(v[name].strip())
            and v[name].strip().lower() != "ra8-tf-lab",
            "disposable topology rejected",
        )
    require(
        isinstance(v["management_bridge"], str)
        and bool(v["management_bridge"].strip())
        and v["management_bridge"].strip().lower() not in {"vmbr0", "vmbr1", "vmbr8", "vmbr19"},
        "unapproved bridge rejected",
    )
    ipaddress.IPv4Interface(v["ipv4_address"])
    ipaddress.IPv4Address(v["ipv4_gateway"])
    require(
        isinstance(v["admin_user"], str)
        and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", v["admin_user"]) is not None,
        "admin identity rejected",
    )
    for name in ("dns_servers", "ssh_public_keys"):
        require(
            isinstance(v[name], list)
            and bool(v[name])
            and all(isinstance(item, str) and bool(item.strip()) for item in v[name]),
            "network/SSH inputs rejected",
        )
    for name, default, minimum, maximum in (
        ("boot_disk_gb", 32, 8, 128),
        ("data_disk_gb", 250, 250, 4096),
        ("cores", 4, 2, 16),
        ("memory_mb", 16384, 8192, 65536),
    ):
        value = v.get(name, default)
        require(type(value) is int and minimum <= value <= maximum, "topology bounds rejected")


def load_witness(raw: str, checkout: Path) -> dict:
    """Root-issued attestation is independent of caller-owned matching JSON."""
    path = runtime.protected_path(raw, private=False)
    require(not path.is_relative_to(checkout), "witness must be outside checkout")
    info = path.stat()
    require(
        info.st_uid == 0 and stat.S_IMODE(info.st_mode) == PRIVATE_MODE,
        "root-issued witness required",
    )
    # A non-root service account must receive this through a protected broker or
    # run the import as the coordinator. Do not relax permissions to read it.
    require(info.st_size <= MAX_WITNESS, "witness exceeds limit")
    return json.loads(
        path.read_text(),
        object_pairs_hook=runtime.unique_object,
        parse_constant=runtime.invalid_constant,
    )


def check_witness(w: dict, config: dict, root: Path, now: float) -> None:
    """Bind approval to inputs, binary, source, key recovery and external inventory."""
    fields = {
        "contract",
        "operation",
        "address",
        "workspace",
        "state_key",
        "issued_at",
        "expires_at",
        "config_sha256",
        "root_sha256",
        "binary_sha256",
        "key_sha256",
        "escrow_recovery_sha256",
        "escrow_verified",
        "exclusive_window",
        "state_absent",
        "collision_free",
        "identity",
        "raw_config",
        "inventory_sha256",
        "token_identity",
        "authority",
    }
    require(isinstance(w, dict) and w.keys() == fields, "witness schema rejected")
    require(
        w["contract"] == "ra8ci-state-import-v1" and w["operation"] == "import",
        "explicit import approval required",
    )
    require(
        w["address"] == ADDRESS
        and w["workspace"] == "default"
        and w["state_key"] == runtime.STATE_KEY,
        "state selection rejected",
    )
    require(
        type(w["issued_at"]) is int
        and type(w["expires_at"]) is int
        and w["issued_at"] <= now <= w["expires_at"] <= w["issued_at"] + TTL,
        "witness expired",
    )
    for name in ("escrow_verified", "state_absent", "collision_free"):
        require(w[name] is True, "external reconciliation required")
    window = w["exclusive_window"]
    require(
        isinstance(window, dict)
        and window.keys() == {"until", "state_key", "no_other_writers", "vm_frozen"}
        and type(window["until"]) is int
        and window["until"] >= w["expires_at"] + 300
        and window["state_key"] == runtime.STATE_KEY
        and window["no_other_writers"] is True
        and window["vm_frozen"] is True,
        "exclusive reconciliation window required",
    )
    require(
        isinstance(w["inventory_sha256"], str)
        and re.fullmatch("[0-9a-f]{64}", w["inventory_sha256"]) is not None,
        "inventory evidence required",
    )
    require(
        isinstance(w["escrow_recovery_sha256"], str)
        and re.fullmatch("[0-9a-f]{64}", w["escrow_recovery_sha256"]) is not None,
        "escrow recovery evidence required",
    )
    require(
        w["config_sha256"] == digest(config) and w["root_sha256"] == root_digest(root),
        "input/source binding rejected",
    )
    require(
        w["binary_sha256"] == hashlib.sha256(Path(config["tofu_binary"]).read_bytes()).hexdigest(),
        "binary binding rejected",
    )
    require(
        w["key_sha256"] == hashlib.sha256(config["state_passphrase"].encode()).hexdigest(),
        "escrow key binding rejected",
    )
    require(
        w["authority"]
        == {
            "user": {"path": "/vms/9100", "privileges": ["VM.Audit"], "inherited": False},
            "token": {"path": "/vms/9100", "privileges": ["VM.Audit"], "inherited": False},
            "privsep": True,
        },
        "audit-only authority required",
    )
    require(
        isinstance(w["token_identity"], str)
        and re.fullmatch(r"[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+", w["token_identity"])
        is not None,
        "token identity rejected",
    )
    v = config["variables"]
    validate_topology(v)
    require(
        v.get("service_enabled") is True
        and v.get("vm_id") == VM_ID
        and v.get("template_vm_id") == TEMPLATE_ID,
        "exact enabled VM required",
    )
    runtime.https_origin(v["proxmox_endpoint"])
    require(
        v.get("network_approved") is True,
        "network approval required",
    )
    require(
        isinstance(v["node_name"], str)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", v["node_name"]) is not None,
        "node rejected",
    )
    identity = w["identity"]
    require(
        isinstance(identity, dict)
        and identity.keys() == {"node", "vmid", "name", "pool", "scsi0", "scsi1", "ide2"},
        "identity schema rejected",
    )
    require(
        identity["node"] == v["node_name"]
        and type(identity["vmid"]) is int
        and identity["vmid"] == VM_ID
        and identity["name"] == v["vm_name"]
        and identity["pool"] == v["pool_id"],
        "external identity mismatch",
    )
    reconcile(w["raw_config"], {"status": "stopped", "vmid": 9100}, w, config)


def attachment(value: str) -> tuple[str, dict]:
    """Reject duplicate/ambiguous attachment attributes."""
    pieces = value.split(",")
    result = {}
    for item in pieces[1:]:
        pair = item.split("=", 1)
        require(len(pair) == PAIR_LENGTH and pair[0] not in result, "attachment rejected")
        result[pair[0]] = pair[1]
    return pieces[0], result


def reconcile(raw: dict, status: dict, w: dict, config: dict) -> None:
    """Check complete external config equality plus explicit physical invariants."""
    require(isinstance(raw, dict) and raw == w["raw_config"], "configuration witness mismatch")
    require(
        status.get("status") == "stopped" and status.get("vmid") == VM_ID, "VM must remain stopped"
    )
    v, identity = config["variables"], w["identity"]
    require(
        raw.get("name") == v["vm_name"]
        and raw.get("protection") == 1
        and raw.get("onboot") == 0
        and raw.get("boot") == "order=scsi0"
        and not raw.get("template", 0),
        "VM safety mismatch",
    )
    devices = {k for k in raw if re.fullmatch(r"(?:scsi|sata|virtio|ide|net|unused)\d+", k)}
    require(devices == {"scsi0", "scsi1", "ide2", "net0"}, "unexpected devices rejected")
    volumes = []
    for disk, store, size in (
        ("scsi0", "boot_datastore_id", v.get("boot_disk_gb", 32)),
        ("scsi1", "data_datastore_id", v.get("data_disk_gb", 250)),
    ):
        volume, options = attachment(raw[disk])
        require(
            volume == identity[disk]
            and volume.startswith(v[store] + ":")
            and re.fullmatch(r"[^:,\s]+:(?:9100/)?vm-9100-disk-[0-9]+(?:\.raw)?", volume)
            is not None,
            "disk ownership mismatch",
        )
        require(
            options.get("format") == "raw"
            and options.get("backup") == "1"
            and options.get("size") == str(size) + "G",
            "raw disk geometry mismatch",
        )
        if disk == "scsi1":
            require(
                size >= MIN_DATA_GIB and options.get("serial") == "RA8CIDATA",
                "data identity mismatch",
            )
        volumes.append(volume)
    require(volumes[0] != volumes[1], "disk collision")
    volume, options = attachment(raw["ide2"])
    require(
        volume == identity["ide2"]
        and volume == v["boot_datastore_id"] + ":vm-9100-cloudinit"
        and options.get("media") == "cdrom",
        "cloud-init identity mismatch",
    )
    _, nic = attachment(raw["net0"])
    require(
        raw["net0"].startswith("virtio=")
        and nic.get("bridge") == v["management_bridge"]
        and nic.get("firewall") == "1"
        and nic.get("link_down") == "1",
        "disconnected NIC required",
    )
    for field, expected in {
        "description": "Persistent ra8ci control VM; database and control-plane only; no CI jobs",
        "cores": v.get("cores", 4),
        "cpu": "host",
        "sockets": 1,
        "ostype": "l26",
        "scsihw": "virtio-scsi-pci",
        "keyboard": "en-us",
        "agent": "enabled=0,type=virtio",
        "ciuser": v["admin_user"],
        "ipconfig0": "ip=" + v["ipv4_address"] + ",gw=" + v["ipv4_gateway"],
        "nameserver": " ".join(v["dns_servers"]),
    }.items():
        require(raw.get(field) == expected, "topology mismatch")
    memory = raw.get("memory")
    require(
        (type(memory) is int or (isinstance(memory, str) and re.fullmatch(r"[1-9][0-9]*", memory)))
        and int(memory) == v.get("memory_mb", 16384),
        "memory topology mismatch",
    )
    require(
        isinstance(raw.get("tags"), str)
        and sorted(raw["tags"].split(";")) == ["persistent", "ra8ci-control", "terraform"],
        "service tags mismatch",
    )
    require(
        unquote(raw["sshkeys"]).strip().splitlines() == [k.strip() for k in v["ssh_public_keys"]],
        "cloud-init SSH identity mismatch",
    )
    require(
        isinstance(raw.get("digest"), str)
        and re.fullmatch("[0-9a-f]{40}", raw["digest"]) is not None,
        "config digest required",
    )


class NoRedirect(HTTPRedirectHandler):
    """Never forward credentials to an alternate authority."""

    def redirect_request(self, *_args: object, **_kwargs: object) -> None:
        """Reject redirects even to a different path on the same host."""
        return


def request(
    config: dict, url: str, method: str, headers: dict, body: bytes | None = None
) -> tuple[int, bytes]:
    """Use verified TLS, bounded responses and no redirects for fixed requests."""
    require(urlsplit(url).scheme == "https", "HTTPS request required")
    context = ssl.create_default_context(cafile=config["ca_file"])
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())
    try:
        with opener.open(
            Request(url, data=body, headers=headers, method=method),  # noqa: S310 -- HTTPS only
            timeout=20,
        ) as response:
            content = response.read(MAX_WITNESS + 1)
            require(len(content) <= MAX_WITNESS, "response exceeds limit")
            return response.status, content
    except HTTPError as error:
        return error.code, b""


def json_request(
    config: dict, url: str, method: str, headers: dict, body: dict | None = None
) -> dict:
    """Decode only successful bounded JSON from the approved endpoints."""
    code, content = request(
        config, url, method, headers, None if body is None else json.dumps(body).encode()
    )
    require(code == HTTPStatus.OK, "identity read failed")
    try:
        decoded = json.loads(
            content,
            object_pairs_hook=runtime.unique_object,
            parse_constant=runtime.invalid_constant,
        )
    except (UnicodeDecodeError, ValueError):
        message = "identity read invalid"
        raise ValueError(message) from None
    require(isinstance(decoded, dict), "identity read invalid")
    return decoded


def audit_read(config: dict, w: dict) -> str:
    """Read the dedicated KV token without printing or placing it in argv."""
    token = runtime.proxmox_token(config)
    require(token.partition("=")[0] == w["token_identity"], "provider identity mismatch")
    endpoint = config["variables"]["proxmox_endpoint"].rstrip("/")
    path = "/api2/json/nodes/" + w["identity"]["node"] + "/qemu/9100/"
    headers = {"Authorization": "PVEAPIToken=" + token}
    raw = json_request(config, endpoint + path + "config", "GET", headers)["data"]
    status = json_request(config, endpoint + path + "status/current", "GET", headers)["data"]
    reconcile(raw, status, w, config)
    return token


def state_absent(config: dict) -> None:
    """Authenticated exact-key S3 HEAD. 403/redirect/unknown are not absence."""
    now = datetime.datetime.now(datetime.UTC)
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    origin = config["s3_endpoint"].rstrip("/")
    host = urlsplit(origin).netloc
    path = "/" + quote(config["s3_bucket"], safe="") + "/" + quote(runtime.STATE_KEY, safe="/")
    empty = hashlib.sha256(b"").hexdigest()
    canonical = (
        "HEAD\n"
        + path
        + "\n\nhost:"
        + host
        + "\nx-amz-content-sha256:"
        + empty
        + "\nx-amz-date:"
        + stamp
        + "\n\nhost;x-amz-content-sha256;x-amz-date\n"
        + empty
    )
    scope = day + "/" + config["s3_region"] + "/s3/aws4_request"
    value = (
        "AWS4-HMAC-SHA256\n"
        + stamp
        + "\n"
        + scope
        + "\n"
        + hashlib.sha256(canonical.encode()).hexdigest()
    )
    key = ("AWS4" + config["s3_secret_key"]).encode()
    for part in (day, config["s3_region"], "s3", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, value.encode(), hashlib.sha256).hexdigest()
    headers = {
        "x-amz-date": stamp,
        "x-amz-content-sha256": empty,
        "Authorization": "AWS4-HMAC-SHA256 Credential="
        + config["s3_access_key"]
        + "/"
        + scope
        + ", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        + signature,
    }
    code, _ = request(config, origin + path, "HEAD", headers)
    require(code == HTTPStatus.NOT_FOUND, "state populated or absence unknown")


def execute(config: dict, root: Path, w: dict) -> None:
    """A failed import may have written state. Never retry or repair automatically."""
    import fcntl  # noqa: PLC0415 -- Linux-only execution, Windows can test pure guards

    runtime.validate_config(config, root)
    for name in ROOT_FILES:
        runtime.protected_path(str(root / name), private=False)
    lock = (root / ".terraform.lock.hcl").read_text()
    require(
        re.search(r'provider "registry.opentofu.org/bpg/proxmox"\s*\{\s*version\s*= "0.83.2"', lock)
        is not None,
        "pinned provider lock required",
    )
    binary = runtime.protected_path(config["tofu_binary"], private=False)
    runtime.protected_path(config["ca_file"])
    directory = runtime.protected_path(config["runtime_directory"], directory=True)
    require(not directory.is_relative_to(root.parents[3]), "runtime must be outside checkout")
    check_witness(w, config, root, time.time())
    lockpath = directory / "state-import.lock"
    open_flags = os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(lockpath, open_flags, 0o600)
    with os.fdopen(fd, "w") as guard:
        runtime.protected_path(str(lockpath))
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix="service-import-", dir=directory) as temporary:
            scratch = Path(temporary)
            runtime.prepare_root(config, root, scratch)
            runtime.verify_version(binary, scratch)
            env = runtime.child_environment(config, scratch)
            runtime.run_child(
                binary,
                [
                    "init",
                    "-input=false",
                    "-no-color",
                    "-lockfile=readonly",
                    "-backend-config=backend.tfbackend.json",
                ],
                scratch,
                env,
            )
            runtime.run_child(binary, ["validate", "-no-color"], scratch, env)
            check_witness(w, config, root, time.time())
            state_absent(config)
            token = audit_read(config, w)
            check_witness(w, config, root, time.time())
            state_absent(config)
            check_witness(w, config, root, time.time())
            env["TF_VAR_proxmox_api_token"] = token
            runtime.run_child(
                binary,
                [
                    "import",
                    "-input=false",
                    "-no-color",
                    "-lock-timeout=0s",
                    ADDRESS,
                    w["identity"]["node"] + "/9100",
                ],
                scratch,
                env,
            )


def _expect_rejected(func: object, *args: object) -> None:
    """Verify that calling ``func(*args)`` raises ``ValueError``."""
    try:
        func(*args)  # type: ignore[operator]
    except ValueError:
        return
    msg = "expected ValueError"
    raise AssertionError(msg)


def _run_selftest() -> int:
    """Exercise topology validation, HTTPS enforcement, and JSON guards offline."""
    valid = {
        "vm_name": "ra8ci-control",
        "pool_id": "ra8-prod",
        "boot_datastore_id": "nvme-prod",
        "data_datastore_id": "zfs-prod",
        "management_bridge": "vmbr99",
        "ipv4_address": "192.0.2.10/24",
        "ipv4_gateway": "192.0.2.1",
        "admin_user": "ra8admin",
        "dns_servers": ["192.0.2.53"],
        "ssh_public_keys": ["ssh-ed25519 AAAAexample"],
    }
    validate_topology(valid)
    for field, bad_val in (
        ("vm_name", 1234),
        ("admin_user", None),
        ("pool_id", "ra8-tf-lab"),
        ("management_bridge", "vmbr0"),
        ("data_disk_gb", 64),
    ):
        broken = dict(valid)
        broken[field] = bad_val
        _expect_rejected(validate_topology, broken)

    require(NoRedirect().redirect_request() is None, "redirect must be refused")
    _expect_rejected(request, {"ca_file": "/nonexistent"}, "http://192.0.2.1/api", "GET", {})
    require(digest({"b": 1, "a": 2}) == digest({"a": 2, "b": 1}), "digest must be canonical")

    print("service_import selftest: PASS")
    return 0


def main() -> int:
    """Accept exactly one explicit operation and redact every runtime failure."""
    if sys.argv[1:] == ["--selftest"]:
        return _run_selftest()
    try:
        require(
            sys.platform == "linux" and sys.argv[1:] == ["import"], "only explicit import supported"
        )
        runtime.reject_ambient()
        os.umask(0o077)
        signal.signal(signal.SIGTERM, runtime.interrupted)
        signal.signal(signal.SIGHUP, runtime.interrupted)
        checkout = Path(__file__).resolve().parents[2]
        path = runtime.protected_path(os.environ.get("RA8_SERVICE_RUNTIME_CONFIG", ""))
        require(
            not path.is_relative_to(checkout) and path.stat().st_size <= runtime.MAX_CONFIG_BYTES,
            "config path rejected",
        )
        config = json.loads(
            path.read_text(),
            object_pairs_hook=runtime.unique_object,
            parse_constant=runtime.invalid_constant,
        )
        witness = load_witness(os.environ.get("RA8_SERVICE_IMPORT_ATTESTATION", ""), checkout)
        execute(config, Path(__file__).parent / "environments/ra8ci-service", witness)
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
        runtime.subprocess.SubprocessError,
        KeyboardInterrupt,
    ):
        print(
            "error: import refused or failed; state may exist after a child failure; "
            "reconcile before any retry.",
            file=sys.stderr,
        )
        return 1
    print("State import completed. Drift audit required. No configuration apply authorized.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
