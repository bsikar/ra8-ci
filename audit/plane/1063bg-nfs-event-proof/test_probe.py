"""Verify table parsing and conservative shared-reload checks with inert observations."""
# ruff: noqa: PT009, PT027

from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import nfs_probe as probe  # noqa: E402 -- explicit fixture path for isolated Python

OPTIONS = "sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,root_squash,no_all_squash"


def stamp(epoch: int) -> str:
    """Render synthetic systemd UTC event clocks without using the live host clock."""
    return datetime.fromtimestamp(epoch, UTC).strftime("[%a %Y-%m-%d %H:%M:%S UTC]")


def unit(marker: str) -> dict:
    """Model actual systemd result fields with a completed exportfs reload."""
    start, stop = (1002, 1002) if marker == "new" else (900, 901)
    return {
        "LoadState": "loaded",
        "ActiveState": "active",
        "SubState": "exited",
        "CanReload": "yes",
        "Type": "oneshot",
        "Result": "success",
        "ReloadResult": "success",
        "InvocationID": "a" * 32,
        "ActiveEnterTimestamp": stamp(800).strip("[]"),
        "ExecReload": "{ path=/usr/sbin/exportfs ; argv[]=/usr/sbin/exportfs -r ; "
        "marker="
        + marker
        + " ; start_time="
        + stamp(start)
        + " ; stop_time="
        + stamp(stop)
        + " ; pid=123 ; code=exited ; status=0 ; }",
    }


def pair() -> tuple[dict, dict]:
    """Provide a completed reload with one exclusive target addition and retained clients."""
    before = {
        "start": 1000,
        "end": 1001,
        "source_sha256": probe.SOURCES,
        "binary_sha256": {"exportfs": "a" * 64},
        "unit_files_sha256": probe.UNIT_FILES,
        "invocation": "a" * 32,
        "unit": unit("old"),
        "service_state": "RUNNING",
        "config": {"protocols": ["NFSV4"]},
        "workers": [["1", "10"]],
        "threads": 1,
        "reload": unit("old")["ExecReload"],
        "clients": {"1": {"status": "confirmed"}},
        "backing": {"/mnt/raid-z2/existing": [1, 2, 0, 0, 0o755, True]},
        "exports": [{"path": "/mnt/raid-z2/existing", "details": "host(" + OPTIONS + ")"}],
    }
    after = copy.deepcopy(before)
    after.update(start=1002, end=1003, unit=unit("new"), reload=unit("new")["ExecReload"])
    after["exports"].append({"path": probe.TARGET, "details": "10.0.10.2(" + OPTIONS + ")"})
    return before, after


def managed() -> tuple[dict, dict]:
    """Model existing middleware definitions and the currently active numeric client."""
    row = {
        "path": "/mnt/raid-z2/existing",
        "enabled": True,
        "security": ["SYS"],
        "hosts": ["10.0.10.2"],
        "networks": [],
        "ro": False,
        "mapall_user": None,
        "mapall_group": None,
        "maproot_user": None,
        "maproot_group": None,
    }
    value = {
        "config": {"allow_nonroot": False, "v4_krb": False, "v4_krb_enabled": False},
        "exports": [{"path": row["path"], "details": "10.0.10.2(" + OPTIONS + ")"}],
    }
    return {"exports": {"1": row}}, value


class Models(unittest.TestCase):
    """Challenge each independently observable reload invariant without running commands."""

    def setUp(self) -> None:
        """Pin all model checks to a known fresh clock."""
        self.clock = patch.object(probe.time, "time", return_value=1004)
        self.clock.start()

    def tearDown(self) -> None:
        """Restore the process clock after each independent model."""
        self.clock.stop()

    def test_normal_completion_and_new_client_are_allowed(self) -> None:
        """New client activity may coexist with unchanged existing identities and state."""
        before, after = pair()
        original = copy.deepcopy((before, after))
        probe.postconditions(before, after)
        self.assertEqual((before, after), original)
        after["clients"]["2"] = {"status": "confirmed"}
        probe.postconditions(before, after)

    def test_running_unit_alone_cannot_certify_reload(self) -> None:
        """An unchanged completion record refuses even when every other observation looks good."""
        before, after = pair()
        after["reload"] = before["reload"]
        with self.assertRaises(ValueError):
            probe.postconditions(before, after)

    def test_cosmetic_or_unknown_fields_do_not_make_a_new_event(self) -> None:
        """Whitespace, weekday spelling and unrelated fields cannot manufacture completion."""
        for change in ("whitespace", "unknown-field", "weekday"):
            before, after = pair()
            raw = before["unit"]["ExecReload"]
            if change == "whitespace":
                raw = raw.replace(" ; ", "   ;   ")
            elif change == "unknown-field":
                raw = raw[:-1] + " ignored=new ; }"
            else:
                raw = raw.replace("Thu", "Fri")
            after["unit"]["ExecReload"] = raw
            after["reload"] = raw
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.postconditions(before, after)

    def test_event_must_be_in_observed_interval_with_real_utc_clocks(self) -> None:
        """A changed PID with stale/future or inconsistent event clocks must still fail."""
        for change in ("stale", "future", "backwards", "timezone", "missing", "bool-clock"):
            before, after = pair()
            raw = after["reload"]
            if change == "stale":
                raw = unit("old")["ExecReload"].replace("pid=123", "pid=456")
            elif change == "future":
                raw = raw.replace(stamp(1002), stamp(1005))
            elif change == "backwards":
                raw = raw.replace("stop_time=" + stamp(1002), "stop_time=" + stamp(1001))
            elif change == "timezone":
                raw = raw.replace("UTC", "CST")
            elif change == "missing":
                raw = raw.replace("start_time=", "missing_start=")
            else:
                with self.assertRaises(ValueError):
                    probe.fresh({"start": True, "end": True}, 1.5)
                continue
            after["unit"]["ExecReload"] = raw
            after["reload"] = raw
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.postconditions(before, after)
        before, after = pair()
        raw = after["reload"].replace(stamp(1002), "[Thu 1970-01-01 00:16:42.125000 UTC]")
        after["unit"]["ExecReload"] = after["reload"] = raw
        probe.postconditions(before, after)

    def test_target_anonymous_root_or_other_identity_refused(self) -> None:
        """Root squashing must resolve to nobody, never root or the application owner."""
        for extra in (
            "anonuid=0",
            "anongid=0",
            "anonuid=100980",
            "anongid=980",
            "anonuid=-2",
            "anonuid=65534,anonuid=0",
            "anonuid=65534,anonuid=65534",
            "anonuid=bad",
            "anonuid =0",
            "Anonuid=0",
        ):
            before, after = pair()
            after["exports"][-1]["details"] = "10.0.10.2(" + OPTIONS + "," + extra + ")"
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                probe.postconditions(before, after)
        before, after = pair()
        after["exports"][-1]["details"] = "10.0.10.2(" + OPTIONS + ",anonuid=65534,anongid=65534)"
        probe.postconditions(before, after)

    def test_conflicting_existing_squash_or_repeated_options_refused(self) -> None:
        """An active positive flag cannot conceal its opposite or a repeated option key."""
        for extra in ("no_root_squash", "all_squash", "rw", "sec=krb5", "anonuid=0,anonuid=65534"):
            metadata, value = managed()
            value["exports"][0]["details"] = "10.0.10.2(" + OPTIONS + "," + extra + ")"
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                probe.admit_existing(metadata, value)

    def test_duplicate_or_multiple_systemd_action_fields_refused(self) -> None:
        """Parse singular fields instead of matching a successful token inside conflicting data."""
        for extra in (
            "status=1",
            "status=0",
            "code=killed",
            "pid=0",
            "path=/other",
            "argv[]=other",
        ):
            value = unit("new")
            value["ExecReload"] = value["ExecReload"][:-1] + extra + " ; }"
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                probe.unit_health(value, completed=True)
        value = unit("new")
        value["ExecReload"] += " ; " + value["ExecReload"]
        with self.assertRaises(ValueError):
            probe.unit_health(value, completed=True)

    def test_reload_failure_or_never_run_cannot_certify_completion(self) -> None:
        """A running oneshot with a failed or unexecuted action cannot become a postcheck."""
        for change in ("failure", "never", "wrong-argv", "wrong-code", "bad-invocation"):
            before, after = pair()
            if change == "failure":
                after["unit"]["ExecReload"] = after["reload"].replace("status=0", "status=1")
            elif change == "never":
                after["unit"]["ExecReload"] = (
                    after["reload"]
                    .replace("pid=123", "pid=0")
                    .replace("code=exited", "code=(null)")
                    .replace(stamp(1002), "[n/a]")
                )
            elif change == "wrong-argv":
                after["unit"]["ExecReload"] = after["reload"].replace(
                    "exportfs -r ;", "exportfs -r -a ;"
                )
            elif change == "wrong-code":
                after["unit"]["ExecReload"] = after["reload"].replace("code=exited", "code=killed")
            else:
                after["unit"]["InvocationID"] = "bad"
            after["reload"] = after["unit"]["ExecReload"]
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.postconditions(before, after)
        value = unit("never")
        value["ExecReload"] = (
            value["ExecReload"]
            .replace("pid=123", "pid=0")
            .replace("code=exited", "code=(null)")
            .replace(stamp(900), "[n/a]")
            .replace(stamp(901), "[n/a]")
        )
        probe.unit_health(value)
        with self.assertRaises(ValueError):
            probe.unit_health(value, completed=True)

    def test_existing_client_loss_or_status_change_refused(self) -> None:
        """Preserve actual observed client registry identities and status."""
        for change in ("remove", "replace", "status"):
            before, after = pair()
            if change == "remove":
                after["clients"].clear()
            elif change == "replace":
                after["clients"] = {"2": {"status": "confirmed"}}
            else:
                after["clients"]["1"]["status"] = "revoked"
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.postconditions(before, after)

    def test_existing_backing_directory_replacement_refused(self) -> None:
        """Unchanged textual export options cannot hide a changed backing directory."""
        before, after = pair()
        after["backing"]["/mnt/raid-z2/existing"][1] = 999
        with self.assertRaises(ValueError):
            probe.postconditions(before, after)

    def test_service_restart_source_binary_or_configuration_change_refused(self) -> None:
        """Reject worker replacement and each configuration/code identity change."""
        for field in (
            "source_sha256",
            "binary_sha256",
            "unit_files_sha256",
            "invocation",
            "config",
            "workers",
            "threads",
        ):
            before, after = pair()
            after[field] = "different"
            with self.subTest(field=field), self.assertRaises(ValueError):
                probe.postconditions(before, after)

    def test_old_export_record_loss_change_or_duplicate_loss_refused(self) -> None:
        """Compare a multiset so duplicate records cannot disappear unnoticed."""
        for change in ("remove", "change", "duplicate-loss"):
            before, after = pair()
            if change == "remove":
                del after["exports"][0]
            elif change == "change":
                after["exports"][0]["details"] = "changed"
            else:
                before["exports"].append(copy.deepcopy(before["exports"][0]))
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.postconditions(before, after)

    def test_zero_extra_or_wrong_target_addition_refused(self) -> None:
        """Require exactly one new target record, rather than a table/count boolean."""
        for change in ("zero", "extra", "wrong-path", "wrong-client", "extra-client"):
            before, after = pair()
            if change == "zero":
                after["exports"].pop()
            elif change == "extra":
                after["exports"].append({"path": "/other", "details": "other"})
            elif change == "wrong-path":
                after["exports"][-1]["path"] += "-wrong"
            elif change == "wrong-client":
                after["exports"][-1]["details"] = "10.0.10.3(" + OPTIONS + ")"
            else:
                after["exports"][-1]["details"] += " other(" + OPTIONS + ")"
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.postconditions(before, after)

    def test_insecure_conflicting_or_missing_options_refused(self) -> None:
        """Do not accept a positive option alongside a contradictory security flag."""
        for options in (
            OPTIONS.replace("rw,", ""),
            OPTIONS.replace("sec=sys,", ""),
            OPTIONS + ",ro",
            OPTIONS + ",insecure",
            OPTIONS + ",all_squash",
            OPTIONS + ",no_root_squash",
            OPTIONS + ",sec=krb5",
            OPTIONS.replace("sync,", ""),
            OPTIONS + ",async",
            OPTIONS + ",crossmnt",
            OPTIONS + ",nohide",
            OPTIONS + ",zfs_snapdir",
            OPTIONS + ",subtree_check",
            OPTIONS + ",insecure_locks",
        ):
            before, after = pair()
            after["exports"][-1]["details"] = "10.0.10.2(" + options + ")"
            with self.subTest(options=options), self.assertRaises(ValueError):
                probe.postconditions(before, after)

    def test_stale_slow_future_and_delayed_result_refused(self) -> None:
        """Admit evidence again after potentially expensive hashing and comparisons."""
        for change in ("stale", "slow", "future", "late"):
            before, after = pair()
            if change == "stale":
                before.update(start=900, end=901)
            elif change == "slow":
                after.update(start=900, end=1003)
            elif change == "future":
                after.update(start=1005, end=1006)
            else:
                original = probe.digest

                def delayed(value: object, encode: object = original) -> str:
                    """Consume freshness while computing export record identities."""
                    result = encode(value)
                    probe.time.time.return_value = 1062
                    return result

            if change == "late":
                with patch.object(probe, "digest", delayed), self.assertRaises(ValueError):
                    probe.postconditions(before, after)
            else:
                with self.subTest(change=change), self.assertRaises(ValueError):
                    probe.postconditions(before, after)

    def test_exportfs_layouts_and_space_paths_bind_to_known_paths(self) -> None:
        """Parse exact managed paths rather than splitting private path names at spaces."""
        metadata = {
            "exports": {
                "1": {"path": "/mnt/a path", "enabled": True},
                "2": {"path": "/mnt/long-path", "enabled": True},
            }
        }
        raw = (
            "/mnt/a path   host(" + OPTIONS + ")\n/mnt/long-path\n  other(" + OPTIONS + ")\n"
        ).encode()
        records = probe.exports(raw, metadata)
        self.assertEqual([row["path"] for row in records], ["/mnt/a path", "/mnt/long-path"])
        self.assertEqual(records[1]["details"], "other(" + OPTIONS + ")")

    def test_unmanaged_disabled_empty_ambiguous_or_malformed_table_refused(self) -> None:
        """Refuse to overwrite reload effects that cannot be tied to managed definitions."""
        cases = [
            (b"/unmanaged host(opts)\n", {"1": {"path": "/managed", "enabled": True}}),
            (b"/managed host(opts)\n", {"1": {"path": "/managed", "enabled": False}}),
            (b"/managed\n", {"1": {"path": "/managed", "enabled": True}}),
            (b"  host(opts)\n", {"1": {"path": "/managed", "enabled": True}}),
            (
                b"/a b host(opts)\n",
                {"1": {"path": "/a", "enabled": True}, "2": {"path": "/a b", "enabled": True}},
            ),
        ]
        for raw, rows in cases:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                probe.exports(raw, {"exports": rows})

    def test_source_pins_equal_observed_readonly_sources(self) -> None:
        """Bind installed source constants to the separately attributed live observation."""
        path = HERE.parent / "1063bb-readonly-nfs-metadata" / "result.json"
        record = json.loads(path.read_bytes())["observed"]
        self.assertEqual(probe.SOURCES, record["installed_source_sha256"])
        self.assertEqual(probe.UNIT_FILES, record["unit_files_sha256"])

    def test_numeric_network_and_world_existing_profiles(self) -> None:
        """Normalize exportfs dotted masks while keeping only exact declared clients."""
        metadata, value = managed()
        probe.admit_existing(metadata, value)
        row = metadata["exports"]["1"]
        row.update(hosts=[], networks=["10.1.0.0/24"])
        value["exports"][0]["details"] = "10.1.0.0/255.255.255.0(" + OPTIONS + ")"
        probe.admit_existing(metadata, value)
        row["networks"] = ["10.0.10.2/32"]
        value["exports"][0]["details"] = "10.0.10.2(" + OPTIONS + ")"
        probe.admit_existing(metadata, value)
        row["networks"] = []
        value["exports"][0]["details"] = "<world>(" + OPTIONS + ")"
        probe.admit_existing(metadata, value)

    def test_existing_named_mapping_matches_active_numeric_identity(self) -> None:
        """Validate root and all-user mappings against source-resolved IDs before reload."""
        metadata, value = managed()
        row = metadata["exports"]["1"]
        row.update(maproot_user="root", maproot_group="root")
        value["exports"][0]["details"] = (
            "10.0.10.2(" + OPTIONS.replace("root_squash", "no_root_squash") + ")"
        )
        with (
            patch.object(probe, "resolve_user", return_value=0),
            patch.object(probe, "resolve_group", return_value=0),
        ):
            probe.admit_existing(metadata, value)
        row.update(maproot_user=None, maproot_group=None, mapall_user="app", mapall_group="app")
        value["exports"][0]["details"] = (
            "10.0.10.2("
            + OPTIONS.replace("no_all_squash", "all_squash")
            + ",anonuid=980,anongid=980)"
        )
        with (
            patch.object(probe, "resolve_user", return_value=980),
            patch.object(probe, "resolve_group", return_value=980),
        ):
            probe.admit_existing(metadata, value)
            with (
                patch.object(probe, "resolve_user", return_value=981),
                self.assertRaises(ValueError),
            ):
                probe.admit_existing(metadata, value)

    def test_existing_configuration_and_table_mismatches_refused(self) -> None:
        """Refuse stale generated profiles, unsupported DNS/security and missing active rows."""
        for change in (
            "insecure",
            "kerberos",
            "ro",
            "client",
            "dns",
            "missing",
            "security",
            "mapping",
        ):
            metadata, value = managed()
            row = metadata["exports"]["1"]
            if change == "insecure":
                value["config"]["allow_nonroot"] = True
            elif change == "kerberos":
                value["config"]["v4_krb"] = True
            elif change == "ro":
                row["ro"] = True
            elif change == "client":
                row["hosts"] = ["10.0.10.3"]
            elif change == "dns":
                row["hosts"] = ["unresolved.example"]
            elif change == "missing":
                value["exports"] = []
            elif change == "security":
                row["security"] = ["KRB5"]
            else:
                row.update(maproot_user="root", mapall_user="app")
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.admit_existing(metadata, value)

    def test_unresolved_existing_mapping_fails_before_any_operation(self) -> None:
        """A stale named account must be found before regeneration could omit its share."""
        metadata, value = managed()
        metadata["exports"]["1"]["maproot_user"] = "missing-user"
        with (
            patch.object(probe, "resolve_user", side_effect=KeyError("inert")),
            self.assertRaises(KeyError),
        ):
            probe.admit_existing(metadata, value)


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "actual Linux/root fixture required")
class ProtectedRead(unittest.TestCase):
    """Exercise actual root-owned read primitives only in a private fixture tree."""

    def test_root_file_bounds_owner_and_ancestry(self) -> None:
        """Accept a protected file and reject writable ancestry, unsafe owner and oversized data."""
        with tempfile.TemporaryDirectory(prefix="ra8ci-nfs-probe-", dir="/root") as temporary:
            root = Path(temporary)
            folder = root / "child"
            folder.mkdir(mode=0o700)
            path = folder / "input"
            path.write_bytes(b"fixture")
            path.chmod(0o600)
            self.assertEqual(probe.read(path), b"fixture")
            folder.chmod(0o777)
            with self.assertRaises(ValueError):
                probe.read(path)
            folder.chmod(0o700)
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                probe.read(path)
            path.chmod(0o600)
            with patch.object(probe, "MAX_FILE", 3), self.assertRaises(ValueError):
                probe.read(path)
            os.chown(path, 980, 980)
            with self.assertRaises(ValueError):
                probe.read(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
