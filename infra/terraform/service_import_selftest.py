# SPDX-License-Identifier: MIT
"""Offline import guards. POSIX ownership and children mocked on Windows."""

from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
import shutil
import sys
import tempfile
import time
import unittest
from collections.abc import Iterator
from contextlib import contextmanager, redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import service_import as target

SOURCE: Path
SCRATCH: Path


@contextmanager
def rejected() -> Iterator[None]:
    """Require an explicit guard failure under normal and optimized Python."""
    try:
        yield
    except ValueError:
        return
    target.require(condition=False, message="expected fixture refusal")


class ImportTests(unittest.TestCase):
    """Exercise the state write boundary without accessing operational inputs."""

    def setUp(self) -> None:
        """Create inert complete approval and exact physical topology."""
        self.temporary = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "repo/infra/terraform/environments/ra8ci-service"
        self.root.mkdir(parents=True)
        for name in target.ROOT_FILES:
            candidate = Path(__file__).parent / "environments/ra8ci-service" / name
            original = SOURCE / "infra/terraform/environments/ra8ci-service" / name
            shutil.copyfile(candidate if candidate.exists() else original, self.root / name)
        self.directory = self.base / "private"
        self.directory.mkdir()
        self.config = dict.fromkeys(target.runtime.FIELDS, "fixture-only")
        self.config.update(
            openbao_address="https://bao.example.invalid",
            s3_endpoint="https://state.example.invalid",
            s3_bucket="fixture-state",
            s3_region="fixture",
            state_passphrase="fixture-key-" * 4,
            tofu_binary=sys.executable,
            runtime_directory=str(self.directory),
            variables={
                "service_enabled": True,
                "vm_id": 9100,
                "template_vm_id": 9101,
                "node_name": "fixture",
                "vm_name": "ra8ci-fixture",
                "pool_id": "ra8ci-service",
                "boot_datastore_id": "fixture",
                "data_datastore_id": "fixture",
                "management_bridge": "vmbr1063",
                "ipv4_address": "192.0.2.10/24",
                "ipv4_gateway": "192.0.2.1",
                "dns_servers": ["192.0.2.1"],
                "admin_user": "ra8ci",
                "ssh_public_keys": ["ssh-ed25519 fixture"],
                "proxmox_endpoint": "https://pve.example.invalid:8006",
                "network_approved": True,
                "off_vm_backup_approved": True,
                "off_vm_backup_target": "fixture",
            },
        )
        raw = {
            "name": "ra8ci-fixture",
            "description": (
                "Persistent ra8ci control VM; database and control-plane only; no CI jobs"
            ),
            "tags": "terraform;ra8ci-control;persistent",
            "protection": 1,
            "onboot": 0,
            "boot": "order=scsi0",
            "digest": "0" * 40,
            "scsi0": "fixture:vm-9100-disk-0,size=32G,format=raw,backup=1",
            "scsi1": "fixture:vm-9100-disk-1,size=250G,format=raw,backup=1,serial=RA8CIDATA",
            "ide2": "fixture:vm-9100-cloudinit,media=cdrom",
            "net0": "virtio=02:00:00:00:91:00,bridge=vmbr1063,firewall=1,link_down=1",
            "cores": 4,
            "cpu": "host",
            "memory": 16384,
            "sockets": 1,
            "ostype": "l26",
            "scsihw": "virtio-scsi-pci",
            "keyboard": "en-us",
            "agent": "enabled=0,type=virtio",
            "ciuser": "ra8ci",
            "sshkeys": "ssh-ed25519%20fixture",
            "ipconfig0": "ip=192.0.2.10/24,gw=192.0.2.1",
            "nameserver": "192.0.2.1",
        }
        now = int(time.time())
        self.witness = {
            "contract": "ra8ci-state-import-v1",
            "operation": "import",
            "address": target.ADDRESS,
            "workspace": "default",
            "state_key": target.runtime.STATE_KEY,
            "issued_at": now - 1,
            "expires_at": now + 200,
            "config_sha256": target.digest(self.config),
            "root_sha256": target.root_digest(self.root),
            "binary_sha256": hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest(),
            "key_sha256": hashlib.sha256(self.config["state_passphrase"].encode()).hexdigest(),
            "escrow_recovery_sha256": "a" * 64,
            "inventory_sha256": "b" * 64,
            "escrow_verified": True,
            "exclusive_window": {
                "until": now + 600,
                "state_key": target.runtime.STATE_KEY,
                "no_other_writers": True,
                "vm_frozen": True,
            },
            "state_absent": True,
            "collision_free": True,
            "identity": {
                "node": "fixture",
                "vmid": 9100,
                "name": "ra8ci-fixture",
                "pool": "ra8ci-service",
                "scsi0": "fixture:vm-9100-disk-0",
                "scsi1": "fixture:vm-9100-disk-1",
                "ide2": "fixture:vm-9100-cloudinit",
            },
            "raw_config": raw,
            "token_identity": "fixture@pve!audit",
            "authority": {
                "user": {"path": "/vms/9100", "privileges": ["VM.Audit"], "inherited": False},
                "token": {"path": "/vms/9100", "privileges": ["VM.Audit"], "inherited": False},
                "privsep": True,
            },
        }

    def check(
        self, witness: dict | None = None, config: dict | None = None, now: float | None = None
    ) -> None:
        """Run the production predicate using only synthetic witness inputs."""
        target.check_witness(
            witness or self.witness,
            config or self.config,
            self.root,
            time.time() if now is None else now,
        )

    def test_complete_witness(self) -> None:
        """Accept complete protected approval grammar."""
        self.check()

    def test_lifecycle_preconditions_before_import(self) -> None:
        """Apply-time gates are enforced independently by the import runtime."""
        for name, value in (
            ("vm_name", "foreign"),
            ("pool_id", "ra8-tf-lab"),
            ("boot_datastore_id", "ra8-tf-lab"),
            ("data_datastore_id", "ra8-tf-lab"),
            ("management_bridge", "vmbr0"),
            ("management_bridge", "vmbr19"),
            ("ipv4_address", "not-an-address"),
            ("ipv4_gateway", "not-an-address"),
            ("admin_user", "bad user"),
            ("dns_servers", []),
            ("ssh_public_keys", []),
            ("boot_disk_gb", 7),
            ("data_disk_gb", 249),
            ("cores", True),
            ("memory_mb", 1),
        ):
            v = dict(self.config["variables"], **{name: value})
            with self.subTest(name=name, value=value), rejected():
                target.validate_topology(v)

    def test_missing_and_extra_fields(self) -> None:
        """Refuse incomplete and extended approval objects."""
        for key in self.witness:
            w = copy.deepcopy(self.witness)
            del w[key]
            with self.subTest(key=key), rejected():
                self.check(w)
        with rejected():
            self.check(dict(self.witness, extra=True))

    def test_binding_selection_escrow_and_authority(self) -> None:
        """Reject stale, unbound, unescrowed or overprivileged approval."""
        changes = {
            "operation": "plan",
            "address": "proxmox_virtual_environment_vm.control[1]",
            "workspace": "other",
            "state_key": "foreign",
            "issued_at": True,
            "expires_at": 0,
            "config_sha256": "0" * 64,
            "root_sha256": "0" * 64,
            "binary_sha256": "0" * 64,
            "key_sha256": "0" * 64,
            "escrow_verified": False,
            "escrow_recovery_sha256": "",
            "inventory_sha256": "",
            "state_absent": False,
            "collision_free": False,
            "exclusive_window": True,
            "token_identity": "bad=secret",
        }
        for key, value in changes.items():
            with self.subTest(key=key), rejected():
                self.check(dict(self.witness, **{key: value}))
        for side in ("user", "token"):
            for key, value in (
                ("path", "/"),
                ("privileges", ["VM.Audit", "VM.Config.Disk"]),
                ("inherited", True),
            ):
                w = copy.deepcopy(self.witness)
                w["authority"][side][key] = value
                with rejected():
                    self.check(w)
        for now in (self.witness["issued_at"] - 1, self.witness["expires_at"] + 1):
            with rejected():
                self.check(now=now)

    def test_memory_readback_schema(self) -> None:
        """Accept PVE integer strings without changing the recorded raw witness."""
        for value in (16384, "16384"):
            w = copy.deepcopy(self.witness)
            w["raw_config"]["memory"] = value
            self.check(w)
            target.require(w["raw_config"]["memory"] == value, "raw witness changed")
        for value in (True, 16384.0, "016384", "+16384", "16384.0", " 16384", "16385", None):
            w = copy.deepcopy(self.witness)
            w["raw_config"]["memory"] = value
            with self.subTest(value=value), rejected():
                self.check(w)

    def test_identity_and_topology_rejections(self) -> None:
        """Reject moved, collided or physically mismatched service identities."""
        for field, value in (
            ("node", "other"),
            ("vmid", 9101),
            ("pool", "other"),
            ("scsi1", "foreign:disk"),
            ("scsi0", self.witness["identity"]["scsi1"]),
            ("ide2", "foreign:cloudinit"),
        ):
            w = copy.deepcopy(self.witness)
            w["identity"][field] = value
            with self.subTest(field=field), rejected():
                self.check(w)
        for field, value in (
            ("onboot", 1),
            ("protection", 0),
            ("boot", "order=scsi1"),
            ("net0", "virtio=fixture,bridge=vmbr1063,firewall=1"),
            ("scsi1", self.witness["raw_config"]["scsi1"].replace("250G", "249G")),
            ("scsi0", self.witness["raw_config"]["scsi0"].replace(",format=raw", "")),
            ("scsi1", self.witness["raw_config"]["scsi1"].replace("RA8CIDATA", "wrong")),
            ("unused0", "foreign"),
            ("cores", 8),
            ("sshkeys", "foreign"),
        ):
            w = copy.deepcopy(self.witness)
            w["raw_config"][field] = value
            with self.subTest(field=field, value=value), rejected():
                self.check(w)
        for status in ({"status": "running", "vmid": 9100}, {"status": "stopped", "vmid": 9101}):
            with rejected():
                target.reconcile(self.witness["raw_config"], status, self.witness, self.config)
        raw = dict(self.witness["raw_config"], digest="1" * 40)
        with rejected():
            target.reconcile(raw, {"status": "stopped", "vmid": 9100}, self.witness, self.config)

    def test_state_unknown_or_populated(self) -> None:
        """Only authenticated exact-key absence can precede import."""
        for code in (200, 204, 301, 403, 500):
            with (
                patch.object(target, "request", return_value=(code, b"")),
                rejected(),
            ):
                target.state_absent(self.config)
        with patch.object(target, "request", return_value=(404, b"")) as request:
            target.state_absent(self.config)
        args = request.call_args.args
        target.require(
            (args[1])
            == ("https://state.example.invalid/fixture-state/ra8ci-service/development.tfstate"),
            "fixture assertion failed",
        )
        target.require((args[2]) == ("HEAD"), "fixture assertion failed")
        target.require(
            ("AWS4-HMAC-SHA256 Credential=") in (args[3]["Authorization"]),
            "fixture assertion failed",
        )

    def test_audit_read_exact_token_and_live_identity(self) -> None:
        """Reconcile two exact VM reads using only the attested token."""
        token = target.runtime.PROXMOX_IDENTITY + "=inert"
        self.witness["token_identity"] = target.runtime.PROXMOX_IDENTITY
        responses = [
            {"data": self.witness["raw_config"]},
            {"data": {"status": "stopped", "vmid": 9100}},
        ]
        with (
            patch.object(target.runtime, "proxmox_token", return_value=token) as resolve,
            patch.object(target, "json_request", side_effect=responses) as request,
        ):
            target.require(
                target.audit_read(self.config, self.witness) == token, "token not reused"
            )
        resolve.assert_called_once_with(self.config)
        calls = request.call_args_list
        target.require([c.args[2] for c in calls] == ["GET", "GET"], "unexpected API write")
        target.require(calls[0].args[1].endswith("/qemu/9100/config"), "wrong config path")
        target.require(calls[1].args[1].endswith("/qemu/9100/status/current"), "wrong status path")
        with (
            patch.object(target.runtime, "proxmox_token", return_value="other@pve!audit=inert"),
            patch.object(target, "json_request") as request,
            rejected(),
        ):
            target.audit_read(self.config, self.witness)
        request.assert_not_called()

    def execute(self, refusal: str = "") -> list:
        """Stage the actual root around a controlled child and metadata boundary."""
        calls = []
        self.calls = calls

        def child(_binary: Path, args: list, _root: Path, env: dict) -> None:
            """Record commands and inject a failure at one selected boundary."""
            calls.append(args)
            target.require((env["TF_WORKSPACE"]) == ("default"), "fixture assertion failed")
            target.require(
                (self.config["state_passphrase"]) not in (" ".join(args)),
                "fixture assertion failed",
            )
            target.require(("TF_LOG") not in (env), "fixture assertion failed")
            target.require(
                not any(k.startswith("TF_VAR_openbao_") for k in env), "Bao input leaked"
            )
            target.require(
                env["TF_VAR_proxmox_api_token"]
                == ("ra8ci-service@pve!development=inert" if args[0] == "import" else ""),
                "credential supplied before final guards",
            )
            if args[0] == refusal:
                target.require(condition=False, message="child refused")

        fcntl = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=lambda *_a: None)
        absence_calls = 0
        final_head_call = 2

        def absence(_config: dict) -> None:
            """Emulate an uncertain response or a final HEAD outliving approval."""
            nonlocal absence_calls
            absence_calls += 1
            if refusal == "absence":
                message = "absent unknown"
                raise ValueError(message)
            if refusal == "expired-head" and absence_calls == final_head_call:
                self.witness["expires_at"] = 0

        with (
            patch.dict(sys.modules, {"fcntl": fcntl}),
            patch.object(target.os, "O_NOFOLLOW", 0, create=True),
            patch.object(target.runtime, "protected_path", side_effect=lambda p, **_kw: Path(p)),
            patch.object(target.runtime, "verify_version"),
            patch.object(target.runtime, "run_child", child),
            patch.object(
                target,
                "state_absent",
                side_effect=absence,
            ),
            patch.object(
                target,
                "audit_read",
                side_effect=ValueError("identity mismatch") if refusal == "identity" else None,
                return_value="ra8ci-service@pve!development=inert",
            ),
        ):
            target.execute(self.config, self.root, self.witness)
        return calls

    def test_fixed_command_and_cleanup(self) -> None:
        """Only import can write state and temporary inputs are removed."""
        calls = self.execute()
        target.require(
            ([c[0] for c in calls]) == (["init", "validate", "import"]), "fixture assertion failed"
        )
        target.require(
            (calls[-1])
            == (
                [
                    "import",
                    "-input=false",
                    "-no-color",
                    "-lock-timeout=0s",
                    target.ADDRESS,
                    "fixture/9100",
                ]
            ),
            "fixture assertion failed",
        )
        target.require(
            ([p.name for p in self.directory.iterdir()]) == (["state-import.lock"]),
            "fixture assertion failed",
        )

    def test_cleanup_on_failures(self) -> None:
        """Every child and reconciliation failure removes private staging."""
        for stage in ("init", "validate", "absence", "identity", "import"):
            with self.subTest(stage=stage), rejected():
                self.execute(stage)
            target.require(
                not any(call[0] == "import" for call in self.calls)
                if stage != "import"
                else self.calls[-1][0] == "import",
                "preflight failure reached state write",
            )
            target.require(
                ([p.name for p in self.directory.iterdir()]) == (["state-import.lock"]),
                "fixture assertion failed",
            )

    def test_bad_witness_before_children(self) -> None:
        """Refuse invalid approval before initialization or state access."""
        self.witness["state_absent"] = False
        with patch.object(target.runtime, "run_child") as child, rejected():
            self.execute()
        child.assert_not_called()
        target.require(not self.calls, "invalid witness invoked child")
        target.require((list(self.directory.iterdir())) == ([]), "fixture assertion failed")

    def test_final_head_expiry(self) -> None:
        """An approval expiring during the last HEAD cannot reach import."""
        with rejected():
            self.execute("expired-head")
        target.require(
            not any(call[0] == "import" for call in self.calls), "expired approval reached import"
        )
        target.require(
            [p.name for p in self.directory.iterdir()] == ["state-import.lock"],
            "expired approval left staging",
        )

    def test_root_witness_provenance(self) -> None:
        """Caller-created matching JSON cannot replace a root-issued witness."""
        path = self.base / "witness.json"
        path.write_text(json.dumps(self.witness))
        for uid, mode, accepted in ((0, 0o600, True), (1, 0o600, False), (0, 0o644, False)):
            info = SimpleNamespace(st_uid=uid, st_mode=mode, st_size=path.stat().st_size)
            with (
                patch.object(target.runtime, "protected_path", return_value=path),
                patch.object(Path, "stat", return_value=info),
            ):
                if accepted:
                    target.require(
                        (target.load_witness(str(path), self.base / "repo")) == (self.witness),
                        "fixture assertion failed",
                    )
                else:
                    with rejected():
                        target.load_witness(str(path), self.base / "repo")

    def test_no_apply_or_extra_args_and_redaction(self) -> None:
        """Unsupported operations fail before protected inputs are opened."""
        for args in ([], ["apply"], ["import", "extra"], ["state", "push"], ["plan"]):
            output = io.StringIO()
            with (
                patch.object(target.sys, "platform", "linux"),
                patch.object(target.sys, "argv", ["runtime", *args]),
                patch.object(target.runtime, "protected_path") as paths,
                redirect_stderr(output),
            ):
                target.require((target.main()) == (1), "fixture assertion failed")
            paths.assert_not_called()
            target.require(
                (self.config["state_passphrase"]) not in (output.getvalue()),
                "fixture assertion failed",
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    options = parser.parse_args()
    SOURCE, SCRATCH = options.source.resolve(), options.scratch.resolve()
    unittest.main(argv=[sys.argv[0]])
