"""Read-only installed NFS evidence and bounded shared-reload postconditions."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import stat
import subprocess
import time
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

if os.name == "posix":
    import grp
    import pwd

TARGET = "/mnt/raid-z2/ra8ci-pgbackrest"
ROOT = Path("/usr/lib/python3/dist-packages/middlewared")
SOURCES = {
    "plugins/nfs.py": "be8f2c4f0ff21e31961f0a12a6294dcd6ae363e221e2ec476402e897882f4c49",
    "plugins/service.py": "7c12a9c696503c82baba29b6952088f60bff54cec50865481b6594cc90d50ee1",
    "plugins/service_/services/nfs.py": (
        "6011293e6f5eb2eb43e33725c7cdadd47a0a1427b47cb75bec20cb681cbdadb0"
    ),
    "plugins/service_/services/base.py": (
        "3f78cb821332a18757104ab4374d921227254cf4e6f479717c85b8a43ffd8f21"
    ),
    "plugins/service_/services/base_interface.py": (
        "87fdf2d22f694d4d129169acbf123e41372985ec7ff2389325b321534f53efc2"
    ),
    "service/service_mixin.py": "2af917baa66aaef2b25ffcbe08c96ae17124b6e31c4772bdd041c636e0517d3b",
    "etc_files/exports.mako": "bb3a423a9971dd28a0aa804521387801cd1cd1116c0749f79c9218130c20c665",
    "etc_files/nfs.conf.mako": "18939dee05ea7578c6e805daf9f9e0544da342d200221e9579f0c1526595690e",
}
UNIT_FILES = {
    "/lib/systemd/system/nfs-server.service": (
        "e2e28ba7993271afa6d40bb7b1d58e895ba7663c9517252a1dd6323d15c0fa67"
    ),
    "/etc/systemd/system/nfs-server.service.d/override.conf": (
        "86a9dab0cb8981f8d99b51065224c25d1d519e7ddbf842b043b1055e757ce154"
    ),
    "/run/systemd/generator/nfs-server.service.d/order-with-mounts.conf": (
        "6591ab3a6cc43008caae25a8340339a8e80eba775dd049b6565c0b5872e3eae4"
    ),
}
CLIENT_FIELDS = {
    "Implementation domain",
    "Implementation name",
    "Implementation time",
    "address",
    "admin-revoked states",
    "callback address",
    "callback state",
    "clientid",
    "minor version",
    "name",
    "seconds from last renew",
    "status",
}
MAX_FILE = 4 * 1024 * 1024
SECONDS = 60
ANONYMOUS_ID = 65534


def require(ok: bool, message: str) -> None:
    """Fail closed without publishing private values or attempting recovery."""
    if not ok:
        raise ValueError(message)


def sha(raw: bytes) -> str:
    """Hash exact public or private bytes without logging their values."""
    return hashlib.sha256(raw).hexdigest()


def digest(value: object) -> str:
    """Use the accepted canonical JSON encoding for retained evidence."""
    return sha((json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode())


def read(path: Path) -> bytes:
    """Read only a root-owned nonwritable file through protected resolved ancestry."""
    path = path.resolve(strict=True)
    for parent in path.parents:
        st = parent.lstat()
        require(
            stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
            "unsafe installed ancestry",
        )
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(
            stat.S_ISREG(before.st_mode) and before.st_uid == 0 and not before.st_mode & 0o022,
            "unsafe installed file",
        )
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(MAX_FILE + 1)
        after = os.fstat(fd)
        require(
            len(raw) <= MAX_FILE
            and (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            )
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            "installed file changed or oversized",
        )
        return raw
    finally:
        os.close(fd)


def query(argv: list[str]) -> bytes:
    """Execute only internal read-only argv; callers never supply an operation packet."""
    result = subprocess.run(  # noqa: S603 -- fixed internal read-only commands
        argv,
        capture_output=True,
        timeout=10,
        check=False,
        env={
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TZ": "UTC",
        },
    )
    require(result.returncode == 0 and len(result.stdout) <= MAX_FILE, "NFS query unavailable")
    return result.stdout


def exports(raw: bytes, metadata: dict) -> list[dict]:
    """Bind each exportfs block to one exact middleware-managed path without exposing it."""
    blocks = []
    for line in raw.decode().splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            blocks.append([line.rstrip()])
        else:
            require(bool(blocks), "export table continuation without path")
            blocks[-1].append(line.strip())
    paths = {row["path"] for row in metadata["exports"].values() if row.get("enabled")}
    records = []
    for lines in blocks:
        candidates = [
            path
            for path in paths
            if lines[0] == path
            or (lines[0].startswith(path) and lines[0][len(path) : len(path) + 1].isspace())
        ]
        require(len(candidates) == 1, "unmanaged or ambiguous export table path")
        path = candidates[0]
        tail = lines[0][len(path) :].strip()
        details = " ".join(([tail] if tail else []) + lines[1:])
        require(bool(details), "empty export table client record")
        records.append({"path": path, "details": details})
    return records


def clients() -> dict:
    """Retain fixed NFS client identity/status fields; omit only the observed renewal age."""
    result = {}
    for entry in Path("/proc/fs/nfsd/clients").iterdir():
        require(
            entry.name.isdecimal() and entry.is_dir() and not entry.is_symlink(),
            "unexpected NFS client directory",
        )
        row = {}
        for line in read(entry / "info").decode().splitlines():
            require(":" in line, "unsupported client info line")
            key, value = line.split(":", 1)
            key = key.strip()
            require(key in CLIENT_FIELDS and key not in row, "unsupported client info field")
            row[key] = value.strip()
        require(set(row) == CLIENT_FIELDS, "incomplete client identity")
        del row["seconds from last renew"]
        result[entry.name] = row
    return result


def workers() -> list[list[str]]:
    """Bind actual nfsd kernel-worker PIDs and start ticks across a reload."""
    result = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            comm = (entry / "comm").read_bytes()
        except FileNotFoundError:
            continue  # Unrelated short-lived processes are outside the worker inventory.
        if comm == b"nfsd\n":
            fields = read(entry / "stat").decode().rsplit(")", 1)[1].split()
            result.append([entry.name, fields[19]])
    require(bool(result), "no NFS workers")
    return sorted(result)


def resolve_user(name: str) -> int:
    """Resolve only public NSS numeric identity, never shadow or credential material."""
    return pwd.getpwnam(name).pw_uid


def resolve_group(name: str) -> int:
    """Resolve existing export mapping names through the public NSS group database."""
    return grp.getgrnam(name).gr_gid


def numeric_client(value: str) -> str:
    """Normalize only literal IPs/networks; a full-length prefix equals its host address."""
    if value == "<world>":
        return value
    if "/" in value:
        address, mask = value.split("/", 1)
        network = ipaddress.ip_network(address.strip("[]") + "/" + mask, strict=True)
        return (
            str(network.network_address)
            if network.prefixlen == network.max_prefixlen
            else str(network)
        )
    return str(ipaddress.ip_address(value.strip("[]")))


def admit_existing(metadata: dict, observation: dict) -> None:
    """Check that current numeric client/mapping definitions already match active records."""
    config = observation["config"]
    require(
        config["allow_nonroot"] is False and config["v4_krb"] is False,
        "unsupported global NFS security profile",
    )
    require(config["v4_krb_enabled"] is False, "computed Kerberos NFS profile unsupported")
    rows = [row for row in metadata["exports"].values() if row.get("enabled")]
    paths = {row["path"] for row in rows}
    require(
        len(paths) == len(rows) and {row["path"] for row in observation["exports"]} == paths,
        "enabled export table coverage differs",
    )
    for row in rows:
        require(row["security"] in ([], ["SYS"]), "unsupported existing export security")
        expected = set()
        for host in row["hosts"]:
            expected.add(str(ipaddress.ip_address(host)))
        for network in row["networks"]:
            expected.add(numeric_client(str(ipaddress.ip_network(network, strict=True))))
        if not expected:
            expected.add("<world>")
        mapall = [row.get("mapall_user"), row.get("mapall_group")]
        maproot = [row.get("maproot_user"), row.get("maproot_group")]
        require(not (any(mapall) and any(maproot)), "conflicting existing identity mappings")
        names = mapall if any(mapall) else maproot
        ids = [
            resolve_user(names[0]) if names[0] else None,
            resolve_group(names[1]) if names[1] else None,
        ]
        no_root = not any(mapall) and ids == [0, 0]
        records = [record for record in observation["exports"] if record["path"] == row["path"]]
        actual = []
        for record in records:
            details = record["details"]
            matches = list(re.finditer(r"([^\s()]+)\(([^()]*)\)", details))
            require(
                " ".join(match[0] for match in matches) == details,
                "unsupported active client syntax",
            )
            for match in matches:
                client = match[1]
                actual.append(numeric_client(client))
                parsed_options = option_fields(match[2])
                options = set(match[2].split(","))
                require(
                    "sec=sys" in options and "secure" in options and "insecure" not in options,
                    "active client security differs",
                )
                require(
                    ("ro" if row["ro"] else "rw") in options
                    and ("rw" if row["ro"] else "ro") not in options,
                    "active client write policy differs",
                )
                require(
                    ("all_squash" if any(mapall) else "no_all_squash") in options,
                    "active all-user mapping differs",
                )
                require(
                    ("no_root_squash" if no_root else "root_squash") in options,
                    "active root mapping differs",
                )
                require(
                    ("root_squash" if no_root else "no_root_squash") not in options
                    and ("no_all_squash" if any(mapall) else "all_squash") not in options,
                    "contradictory active squash flags",
                )
                require(parsed_options.get("sec") == "sys", "contradictory active security flavor")
                for key, numeric in zip(("anonuid", "anongid"), ids, strict=True):
                    values = [
                        option.split("=", 1)[1]
                        for option in options
                        if option.startswith(key + "=")
                    ]
                    require(len(values) <= 1, "duplicate active identity mapping")
                    effective = int(values[0]) if values else 65534
                    require(
                        effective == (numeric if numeric is not None and not no_root else 65534),
                        "active numeric mapping differs",
                    )
        require(Counter(actual) == Counter(expected), "active client addresses differ")


def fresh(value: dict, now: float) -> None:
    """Bound actual NFS readback acquisition and age independently."""
    require(
        all(type(item) in (int, float) for item in (value["start"], value["end"], now)),
        "numeric NFS evidence clocks required",
    )
    require(
        0 <= value["end"] - value["start"] <= SECONDS and 0 <= now - value["end"] <= SECONDS,
        "NFS evidence stale or slow",
    )


def action_fields(raw: str) -> dict[str, str]:
    """Parse one systemd action record and reject repeated or conflicting field names."""
    require(type(raw) is str, "systemd action text required")
    value = raw.strip()
    require(value.startswith("{") and value.endswith("}"), "one systemd action record required")
    value = value[1:-1]
    require("{" not in value and "}" not in value, "multiple systemd action records")
    result = {}
    for raw_token in value.split(";"):
        token = raw_token.strip()
        if not token:
            continue
        require("=" in token, "malformed systemd action field")
        key, content = (part.strip() for part in token.split("=", 1))
        require(bool(key) and key not in result, "duplicate systemd action field")
        result[key] = content
    require(
        {"path", "argv[]", "pid", "code", "status", "start_time", "stop_time"} <= set(result),
        "incomplete systemd action record",
    )
    return result


def option_fields(raw: str) -> dict[str, str | None]:
    """Reject repeated option keys before evaluating security or numeric mappings."""
    result = {}
    for token in raw.split(","):
        require(
            token == token.strip() and not any(char.isspace() for char in token),
            "noncanonical export option",
        )
        key, separator, value = token.partition("=")
        require(
            re.fullmatch(r"[a-z][a-z0-9_]*", key) is not None and key not in result,
            "duplicate or invalid export option",
        )
        require(not separator or bool(value), "empty export option value")
        result[key] = value if separator else None
    return result


def event_time(value: str) -> float:
    """Parse UTC systemd timestamps semantically, independent of surrounding whitespace."""
    value = " ".join(value.strip().removeprefix("[").removesuffix("]").split())
    for pattern in ("%a %Y-%m-%d %H:%M:%S UTC", "%a %Y-%m-%d %H:%M:%S.%f UTC"):
        try:
            return datetime.strptime(value, pattern).replace(tzinfo=UTC).timestamp()
        except ValueError:
            continue
    message = "unsupported systemd UTC timestamp"
    raise ValueError(message)


def event_identity(unit: dict) -> tuple[int, float | None, float | None]:
    """Bind one actual executed action, not serialization details or unknown fields."""
    fields = action_fields(unit["ExecReload"])
    if fields["code"] == "(null)" and fields["pid"] == "0":
        require(
            fields["start_time"] == fields["stop_time"] == "[n/a]",
            "unexecuted action clock mismatch",
        )
        return 0, None, None
    start, stop = event_time(fields["start_time"]), event_time(fields["stop_time"])
    require(stop >= start, "reload event clock order")
    return int(fields["pid"]), start, stop


def unit_health(unit: dict, *, completed: bool = False) -> None:
    """Check actual result fields; an unexecuted reload is allowed only before a change."""
    require(
        all(
            unit.get(k) == v
            for k, v in {
                "LoadState": "loaded",
                "ActiveState": "active",
                "SubState": "exited",
                "CanReload": "yes",
                "Type": "oneshot",
                "Result": "success",
                "ReloadResult": "success",
            }.items()
        ),
        "NFS unit is not healthy and reloadable",
    )
    fields = action_fields(unit["ExecReload"])
    require(
        fields["path"] == "/usr/sbin/exportfs" and fields["argv[]"] == "/usr/sbin/exportfs -r",
        "unsupported reload command",
    )
    require(fields["status"] == "0" and fields["pid"].isdecimal(), "failed reload result")
    completed_ok = fields["code"] == "exited" and int(fields["pid"]) > 0
    never_run = fields["code"] == "(null)" and fields["pid"] == "0"
    require(completed_ok or (not completed and never_run), "reload completion absent or failed")
    event_identity(unit)
    event_time(unit["ActiveEnterTimestamp"])
    require(
        re.fullmatch(r"[0-9a-f]{32}", unit["InvocationID"]) is not None, "unit invocation identity"
    )


def observe(metadata: dict, guard: object) -> dict:
    """Collect only root-private read-only NFS evidence under the caller's guard."""
    require(os.name == "posix" and os.geteuid() == 0, "Linux root required")
    start = time.time()
    guard()
    source_hashes = {name: sha(read(ROOT / name)) for name in SOURCES}
    require(source_hashes == SOURCES, "installed middleware source drift")
    unit = dict(
        line.split("=", 1)
        for line in query(
            [
                "/usr/bin/systemctl",
                "show",
                "nfs-server.service",
                "--property=LoadState,ActiveState,SubState,CanReload,Type,Result,ReloadResult,ExecReload,InvocationID,FragmentPath,DropInPaths,ActiveEnterTimestamp",
            ]
        )
        .decode()
        .splitlines()
        if "=" in line
    )
    paths = {unit["FragmentPath"], *unit["DropInPaths"].split()}
    require(paths == set(UNIT_FILES), "NFS unit path drift")
    require({path: sha(read(Path(path))) for path in paths} == UNIT_FILES, "NFS unit bytes drift")
    unit_health(unit)
    reload = unit["ExecReload"]
    guard()
    service = json.loads(
        query(
            ["/usr/bin/midclt", "call", "service.query", '[["service","=","nfs"]]', '{"get":true}']
        )
    )
    require(service["state"] == "RUNNING", "NFS middleware service not running")
    config = json.loads(query(["/usr/bin/midclt", "call", "nfs.config"]))
    require("NFSV4" in config["protocols"], "NFSv4 unavailable")
    raw_shares = json.loads(
        query(
            [
                "/usr/bin/midclt",
                "call",
                "sharing.nfs.query",
                "[]",
                "{}",
            ]
        )
    )
    require(
        all(not row["enabled"] or row.get("locked", False) is False for row in raw_shares),
        "enabled existing NFS share locked",
    )
    require(
        {str(row["id"]): {k: v for k, v in row.items() if k != "locked"} for row in raw_shares}
        == metadata["exports"],
        "NFS definition changed during probe",
    )
    backing = {}
    for row in raw_shares:
        if row["enabled"]:
            path = Path(row["path"])
            st = path.lstat()
            require(stat.S_ISDIR(st.st_mode), "existing export backing is not a real directory")
            backing[row["path"]] = [
                st.st_dev,
                st.st_ino,
                st.st_uid,
                st.st_gid,
                stat.S_IMODE(st.st_mode),
                path.is_mount(),
            ]
    manual = Path("/etc/exports.d")
    require(
        manual.is_dir() and not manual.is_symlink() and not list(manual.iterdir()),
        "exports.d must already exist and be entirely empty",
    )
    attributes = json.loads(
        query(
            [
                "/usr/bin/midclt",
                "call",
                "filesystem.stat",
                "/etc/exports.d",
            ]
        )
    )
    require("IMMUTABLE" in attributes["attributes"], "exports.d must already be immutable")
    result = {
        "contract": "ra8ci-1063bg-nfs-observation-v1",
        "start": start,
        "source_sha256": source_hashes,
        "binary_sha256": {
            path: sha(read(Path(path))) for path in ("/usr/bin/systemctl", "/usr/sbin/exportfs")
        },
        "unit_files_sha256": UNIT_FILES,
        "unit": unit,
        "invocation": unit["InvocationID"],
        "reload": reload,
        "service_state": service["state"],
        "config": config,
        "clients": clients(),
        "backing": backing,
        "workers": workers(),
        "threads": int(read(Path("/proc/fs/nfsd/threads"))),
        "exports": exports(query(["/usr/sbin/exportfs", "-v"]), metadata),
    }
    require(result["threads"] == len(result["workers"]), "NFS worker count differs")
    admit_existing(metadata, result)
    guard()
    result["end"] = time.time()
    fresh(result, time.time())
    return result


def postconditions(before: dict, after: dict) -> None:
    """Check observed reload completion, stable workers/clients and one target table record."""
    now = time.time()
    fresh(before, now)
    fresh(after, now)
    unit_health(before["unit"])
    unit_health(after["unit"], completed=True)
    for value in (before, after):
        require(
            value["reload"] == value["unit"]["ExecReload"]
            and value["invocation"] == value["unit"]["InvocationID"]
            and value["service_state"] == "RUNNING",
            "NFS observation field binding",
        )
    for field in (
        "source_sha256",
        "binary_sha256",
        "unit_files_sha256",
        "invocation",
        "config",
        "workers",
        "threads",
    ):
        require(
            before[field] == after[field], "shared NFS service identity or configuration changed"
        )
    old_event, new_event = event_identity(before["unit"]), event_identity(after["unit"])
    require(old_event != new_event, "new semantic reload event not observed")
    require(
        new_event[1] >= math.floor(before["end"]) and new_event[2] <= after["end"],
        "reload event outside observed change interval",
    )
    require(
        all(after["clients"].get(key) == value for key, value in before["clients"].items()),
        "existing NFS client identity or status changed",
    )
    require(
        all(after["backing"].get(key) == value for key, value in before["backing"].items()),
        "existing export backing identity changed",
    )
    old = Counter(digest(row) for row in before["exports"])
    new = Counter(digest(row) for row in after["exports"])
    require(not old - new, "existing active export table record changed")
    additions = list((new - old).elements())
    require(len(additions) == 1, "one active export table addition required")
    row = next(row for row in after["exports"] if digest(row) == additions[0])
    match = re.fullmatch(r"10\.0\.10\.2\(([^()]*)\)", row["details"])
    require(row["path"] == TARGET and match is not None, "unexpected active target client")
    parsed_options = option_fields(match[1])
    options = match[1].split(",")
    require(
        {
            "sec=sys",
            "rw",
            "root_squash",
            "no_all_squash",
            "secure",
            "sync",
            "hide",
            "no_subtree_check",
        }
        <= set(options),
        "unexpected target export security",
    )
    require(
        not {
            "ro",
            "insecure",
            "no_root_squash",
            "all_squash",
            "async",
            "crossmnt",
            "nohide",
            "zfs_snapdir",
            "subtree_check",
            "insecure_locks",
            "no_auth_nlm",
        }
        & set(options)
        and all(not option.startswith("sec=") or option == "sec=sys" for option in options),
        "contradictory target export security",
    )
    for key in ("anonuid", "anongid"):
        value = parsed_options.get(key, str(ANONYMOUS_ID))
        require(
            type(value) is str and value.isdecimal() and int(value) == ANONYMOUS_ID,
            "target anonymous identity must remain nobody",
        )
    now = time.time()
    fresh(before, now)
    fresh(after, now)


if __name__ == "__main__":
    message = "UNAPPLIED read-only evidence library; no operational CLI."
    raise SystemExit(message)
