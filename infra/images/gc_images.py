#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Stale-image garbage collector keeping the last 2 promoted generations per tier."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manifest_check

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = REPO_ROOT / "infra" / "images" / "manifest.json"
DEFAULT_KEEP_PROMOTED = 2
DEFAULT_CANDIDATE_MAX_AGE_HOURS = 24
EXPECTED_DRY_RUN_DELETIONS = 4
CLI_TIMEOUT_SECONDS = 120
PRINTABLE_ASCII_MIN = 32
ASCII_DEL = 127


class GCError(ValueError):
    """Raised when retention settings or live CLI queries fail validation."""


def _validate_cli_identifier(value: str, label: str) -> str:
    """Reject empty, leading-dash, whitespace, or control-byte cloud resource identifiers."""
    if (
        not value
        or value.startswith("-")
        or any(
            ch.isspace() or ord(ch) < PRINTABLE_ASCII_MIN or ord(ch) == ASCII_DEL for ch in value
        )
    ):
        msg = f"invalid {label}: {value!r}"
        raise GCError(msg)
    return value


@dataclass(frozen=True)
class ImageRecord:
    """One golden or candidate image artifact in a specific tier and OS pool."""

    tier: str
    os_name: str
    image_id: str
    name: str
    channel: str
    created_at: datetime
    generation: int = 0
    pinned: bool = False
    in_use: bool = False


@dataclass(frozen=True)
class GCDecision:
    """Retention or deletion decision for a single image artifact."""

    tier: str
    os_name: str
    image_id: str
    name: str
    channel: str
    delete: bool
    reason: str


class ImageGCDriver(Protocol):
    """Tier backend interface for listing and deleting stale image artifacts."""

    def list_images(self) -> list[ImageRecord]:
        """Return all tracked candidate and promoted images across configured tiers."""

    def delete_image(self, record: ImageRecord) -> None:
        """Delete the specified stale image artifact."""


def _decide_record(
    rec: ImageRecord,
    *,
    kept_promoted_ids: set[str],
    keep_promoted: int,
    candidate_cutoff: datetime,
    candidate_max_age_hours: int,
) -> GCDecision:
    if rec.pinned:
        return GCDecision(
            rec.tier,
            rec.os_name,
            rec.image_id,
            rec.name,
            rec.channel,
            delete=False,
            reason="pinned",
        )
    if rec.in_use:
        return GCDecision(
            rec.tier,
            rec.os_name,
            rec.image_id,
            rec.name,
            rec.channel,
            delete=False,
            reason="in_use",
        )
    if rec.channel == "promoted":
        kept = rec.image_id in kept_promoted_ids
        return GCDecision(
            rec.tier,
            rec.os_name,
            rec.image_id,
            rec.name,
            rec.channel,
            delete=not kept,
            reason=(
                f"within_last_{keep_promoted}_promoted"
                if kept
                else f"superseded_promoted_gt_{keep_promoted}"
            ),
        )
    stale = rec.created_at < candidate_cutoff
    return GCDecision(
        rec.tier,
        rec.os_name,
        rec.image_id,
        rec.name,
        rec.channel,
        delete=stale,
        reason=f"stale_candidate_gt_{candidate_max_age_hours}h" if stale else "fresh_candidate",
    )


def evaluate_gc(
    records: list[ImageRecord],
    *,
    keep_promoted: int = DEFAULT_KEEP_PROMOTED,
    candidate_max_age_hours: int = DEFAULT_CANDIDATE_MAX_AGE_HOURS,
    now: datetime | None = None,
) -> list[GCDecision]:
    """Evaluate retention per ``(tier, os_name)``, keeping last ``keep_promoted`` images."""
    if keep_promoted < 1:
        msg = "keep_promoted must be >= 1"
        raise GCError(msg)
    current_time = now or datetime.now(UTC)
    candidate_cutoff = current_time - timedelta(hours=candidate_max_age_hours)

    grouped: dict[tuple[str, str], list[ImageRecord]] = defaultdict(list)
    for rec in records:
        grouped[(rec.tier, rec.os_name)].append(rec)

    decisions: list[GCDecision] = []
    for key in sorted(grouped):
        bucket = grouped[key]
        promoted = [r for r in bucket if r.channel == "promoted"]
        promoted.sort(key=lambda r: (r.created_at, r.generation, r.name), reverse=True)
        kept_promoted_ids = {
            rec.image_id
            for idx, rec in enumerate(promoted)
            if idx < keep_promoted or rec.pinned or rec.in_use
        }
        decisions.extend(
            _decide_record(
                rec,
                kept_promoted_ids=kept_promoted_ids,
                keep_promoted=keep_promoted,
                candidate_cutoff=candidate_cutoff,
                candidate_max_age_hours=candidate_max_age_hours,
            )
            for rec in sorted(bucket, key=lambda r: (r.channel, r.created_at, r.name))
        )
    return decisions


def parse_timestamp(raw: str) -> datetime:
    """Parse RFC3339 timestamps into UTC ``datetime``."""
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _extract_refs_from_obj(node: object, refs: set[str]) -> None:
    """Recursively collect image/template references from controller config JSON."""
    ref_keys = {
        "gallery_image_id",
        "image",
        "image_id",
        "image_family",
        "source_image",
        "template_path",
    }
    if isinstance(node, dict):
        for key, val in node.items():
            if key in ref_keys and isinstance(val, str) and val.strip():
                refs.add(val.strip())
            else:
                _extract_refs_from_obj(val, refs)
    elif isinstance(node, list):
        for item in node:
            _extract_refs_from_obj(item, refs)


def collect_config_in_use_refs(config_dirs: list[Path]) -> set[str]:
    """Scan JSON controller configs under ``config_dirs`` for active image references."""
    refs: set[str] = set()
    for directory in config_dirs:
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*.json")):
            try:
                parsed = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            _extract_refs_from_obj(parsed, refs)
    return refs


def _matches_in_use(image_id: str, name: str, active_refs: set[str]) -> bool:
    """Return True when ``image_id`` or ``name`` is referenced by active configs or VMs."""
    if not active_refs:
        return False
    id_low = image_id.lower()
    name_low = name.lower()
    for ref in active_refs:
        ref_low = ref.lower()
        if ref_low in {id_low, name_low} or id_low.endswith("/" + ref_low):
            return True
    return False


SUPPORTED_LIVE_TIERS = frozenset({"azure", "gcp"})


@dataclass(frozen=True)
class GCDriverConfig:
    """Configuration bundle for :class:`LiveCLIGCDriver`."""

    tiers: set[str] | None = None
    gcp_project: str = ""
    azure_rg: str = "rg-ra8ci-images"
    azure_gallery: str = "ra8ci_gallery"
    active_refs: set[str] | None = None
    config_dirs: list[Path] | None = None


class LiveCLIGCDriver:
    """Multi-tier image inventory and deletion driver using Azure/GCP CLIs."""

    def __init__(
        self,
        config: GCDriverConfig | None = None,
        *,
        tiers: set[str] | None = None,
        gcp_project: str = "",
        config_dirs: list[Path] | None = None,
    ) -> None:
        """Initialize the live CLI driver scoped to ``tiers``."""
        cfg = config or GCDriverConfig(
            tiers=tiers, gcp_project=gcp_project, config_dirs=config_dirs
        )
        self.gcp_project = cfg.gcp_project.strip()
        if cfg.tiers is None:
            self.tiers = {"azure", "gcp"} if self.gcp_project else {"azure"}
        else:
            self.tiers = set(cfg.tiers)
        unsupported = sorted(self.tiers - SUPPORTED_LIVE_TIERS)
        if unsupported:
            msg = f"unsupported live GC tier(s) (not implemented): {', '.join(unsupported)}"
            raise GCError(msg)
        if "gcp" in self.tiers:
            self.gcp_project = _validate_cli_identifier(self.gcp_project, "gcp_project")
        self.azure_rg = _validate_cli_identifier(cfg.azure_rg.strip(), "azure_rg")
        self.azure_gallery = _validate_cli_identifier(cfg.azure_gallery.strip(), "azure_gallery")
        self.active_refs = set(cfg.active_refs or set())
        if cfg.config_dirs:
            self.active_refs.update(collect_config_in_use_refs(cfg.config_dirs))

    def _run_json_cli(self, argv: list[str], label: str) -> list[object]:
        """Run a cloud inventory CLI and raise ``GCError`` on failure or invalid JSON."""
        try:
            proc = subprocess.run(  # noqa: S603 -- validated fixed CLI argv
                argv,
                capture_output=True,
                text=True,
                check=False,
                timeout=CLI_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            msg = f"{label} CLI failed: {exc}"
            raise GCError(msg) from exc
        if proc.returncode != 0:
            err_detail = (proc.stderr or proc.stdout).strip()[:240]
            msg = f"{label} CLI exited {proc.returncode}: {err_detail or 'no output'}"
            raise GCError(msg)
        stdout = proc.stdout.strip()
        if not stdout:
            return []
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError as exc:
            msg = f"{label} CLI returned invalid JSON: {exc}"
            raise GCError(msg) from exc
        if not isinstance(parsed, list):
            msg = f"{label} CLI returned non-list JSON payload"
            raise GCError(msg)
        return parsed

    def _active_azure_image_refs(self, az_bin: str) -> set[str]:
        """Query active Azure VMs in ``azure_rg`` for currently referenced image IDs."""
        rows = self._run_json_cli(
            [
                az_bin,
                "vm",
                "list",
                "--resource-group",
                self.azure_rg,
                "--query",
                "[].storageProfile.imageReference.id",
                "-o",
                "json",
            ],
            "azure active VM list",
        )
        return {str(r).strip() for r in rows if isinstance(r, str) and r.strip()}

    def _active_gcp_image_refs(self, gcloud_bin: str) -> set[str]:
        """Query active GCP instances for currently referenced boot disk source images."""
        rows = self._run_json_cli(
            [
                gcloud_bin,
                "compute",
                "instances",
                "list",
                f"--project={self.gcp_project}",
                "--format=json",
            ],
            "gcp active instance list",
        )
        refs: set[str] = set()
        for item in rows:
            if not isinstance(item, dict):
                continue
            for disk in item.get("disks") or []:
                if not isinstance(disk, dict):
                    continue
                for key in ("sourceImage", "source"):
                    val = disk.get(key)
                    if isinstance(val, str) and val.strip():
                        refs.add(val.strip())
                for lic in disk.get("licenses") or []:
                    if isinstance(lic, str) and lic.strip():
                        refs.add(lic.strip())
        return refs

    def list_images(self) -> list[ImageRecord]:
        """List Azure Compute Gallery and GCP Compute Engine golden/candidate images."""
        records: list[ImageRecord] = []
        if "azure" in self.tiers:
            records.extend(self._list_azure())
        if "gcp" in self.tiers:
            records.extend(self._list_gcp())
        return records

    def _list_azure(self) -> list[ImageRecord]:
        az_bin = shutil.which("az")
        if not az_bin:
            msg = "az CLI not found on PATH (required for azure tier GC)"
            raise GCError(msg)
        active = set(self.active_refs) | self._active_azure_image_refs(az_bin)
        out: list[ImageRecord] = []
        for image_def, os_name in (
            ("ra8ci-linux-ubuntu2404", "linux"),
            ("ra8ci-win-2025", "windows"),
        ):
            parsed = self._run_json_cli(
                [
                    az_bin,
                    "sig",
                    "image-version",
                    "list",
                    "--resource-group",
                    self.azure_rg,
                    "--gallery-name",
                    self.azure_gallery,
                    "--gallery-image-definition",
                    image_def,
                    "-o",
                    "json",
                ],
                f"azure gallery list ({image_def})",
            )
            for item in parsed:
                if not isinstance(item, dict):
                    continue
                tags = item.get("tags") or {}
                pub = item.get("publishingProfile") or {}
                excl = bool(pub.get("excludeFromLatest", False))
                channel = str(tags.get("channel") or ("candidate" if excl else "promoted"))
                created = parse_timestamp(str(pub.get("publishedDate") or "1970-01-01T00:00:00Z"))
                image_id = str(item["id"])
                name = f"{image_def}/{item['name']}"
                out.append(
                    ImageRecord(
                        tier="azure",
                        os_name=os_name,
                        image_id=image_id,
                        name=name,
                        channel=channel,
                        created_at=created,
                        pinned=str(tags.get("pinned", "")).lower() == "true",
                        in_use=_matches_in_use(image_id, name, active),
                    )
                )
        return out

    def _list_gcp(self) -> list[ImageRecord]:
        gcloud_bin = shutil.which("gcloud")
        if not gcloud_bin:
            msg = "gcloud CLI not found on PATH (required for gcp tier GC)"
            raise GCError(msg)
        active = set(self.active_refs) | self._active_gcp_image_refs(gcloud_bin)
        parsed = self._run_json_cli(
            [
                gcloud_bin,
                "compute",
                "images",
                "list",
                f"--project={self.gcp_project}",
                "--no-standard-images",
                "--filter=labels.managed-by=ra8-ci",
                "--format=json",
            ],
            "gcp image list",
        )
        out: list[ImageRecord] = []
        for item in parsed:
            if not isinstance(item, dict):
                continue
            labels = item.get("labels") or {}
            channel = str(
                labels.get("channel") or ("promoted" if item.get("family") else "candidate")
            )
            image_id = str(item["selfLink"])
            name = str(item["name"])
            out.append(
                ImageRecord(
                    tier="gcp",
                    os_name=str(labels.get("os") or "linux"),
                    image_id=image_id,
                    name=name,
                    channel=channel,
                    created_at=parse_timestamp(str(item["creationTimestamp"])),
                    pinned=str(labels.get("pinned", "")).lower() == "true",
                    in_use=_matches_in_use(image_id, name, active),
                )
            )
        return out

    def delete_image(self, record: ImageRecord) -> None:
        """Delete a stale Azure gallery version or GCP image via CLI."""
        if record.tier == "azure":
            image_id = _validate_cli_identifier(record.image_id, "azure image_id")
            az_bin = shutil.which("az")
            if not az_bin:
                msg = "az CLI not found on PATH"
                raise GCError(msg)
            subprocess.run(  # noqa: S603 -- fixed az CLI delete command
                [az_bin, "sig", "image-version", "delete", "--ids", image_id],
                check=True,
                timeout=CLI_TIMEOUT_SECONDS,
            )
        elif record.tier == "gcp":
            project = _validate_cli_identifier(self.gcp_project, "gcp_project")
            name = _validate_cli_identifier(record.name, "gcp image name")
            gcloud_bin = shutil.which("gcloud")
            if not gcloud_bin:
                msg = "gcloud CLI not found on PATH"
                raise GCError(msg)
            subprocess.run(  # noqa: S603 -- fixed gcloud CLI delete command
                [
                    gcloud_bin,
                    "compute",
                    "images",
                    "delete",
                    f"--project={project}",
                    "--quiet",
                    "--",
                    name,
                ],
                check=True,
                timeout=CLI_TIMEOUT_SECONDS,
            )
        else:
            msg = f"unsupported live GC delete tier: {record.tier}"
            raise GCError(msg)


def run_gc(
    driver: ImageGCDriver,
    *,
    keep_promoted: int = DEFAULT_KEEP_PROMOTED,
    candidate_max_age_hours: int = DEFAULT_CANDIDATE_MAX_AGE_HOURS,
    apply: bool = False,
    now: datetime | None = None,
) -> dict[str, object]:
    """Scan image inventory, evaluate retention, and delete only when ``apply`` is True."""
    records = driver.list_images()
    by_id = {r.image_id: r for r in records}
    decisions = evaluate_gc(
        records,
        keep_promoted=keep_promoted,
        candidate_max_age_hours=candidate_max_age_hours,
        now=now,
    )
    deleted: list[str] = []
    for dec in decisions:
        if dec.delete and apply:
            driver.delete_image(by_id[dec.image_id])
            deleted.append(dec.image_id)
    return {
        "schema": 1,
        "apply": apply,
        "keep_promoted": keep_promoted,
        "candidate_max_age_hours": candidate_max_age_hours,
        "scanned": len(records),
        "to_delete": sum(1 for d in decisions if d.delete),
        "deleted": deleted,
        "decisions": [asdict(d) for d in decisions],
    }


class _StubGCDriver:
    """Offline fixture driver for ``--selftest``."""

    def __init__(self, records: list[ImageRecord]) -> None:
        self._records = records
        self.deleted: list[str] = []

    def list_images(self) -> list[ImageRecord]:
        return list(self._records)

    def delete_image(self, record: ImageRecord) -> None:
        self.deleted.append(record.image_id)


def _selftest_in_use_and_fail_loud() -> bool:
    """Verify zero-arg default, fail-loud CLI errors, and config/VM ``in_use`` detection."""
    failures: list[str] = []
    zero_arg_drv = LiveCLIGCDriver()
    if zero_arg_drv.tiers != {"azure"}:
        failures.append(f"zero-arg driver tiers={zero_arg_drv.tiers!r}")

    with patch.object(shutil, "which", return_value=None):
        try:
            zero_arg_drv.list_images()
        except GCError:
            pass
        else:
            failures.append("swallowed missing az CLI")

    with (
        patch.object(shutil, "which", return_value="/usr/bin/az"),
        patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["az"], 1, "", "AADSTS expired token"),
        ),
    ):
        try:
            zero_arg_drv.list_images()
        except GCError as exc:
            if "AADSTS" not in str(exc):
                failures.append(f"missing error detail: {exc}")
        else:
            failures.append("swallowed non-zero az exit")

    with tempfile.TemporaryDirectory() as tmp:
        cfg_dir = Path(tmp)
        (cfg_dir / "controller.json").write_text(
            json.dumps({"provider_config": {"gallery_image_id": "/subs/1/versions/0.1.0"}}),
            encoding="utf-8",
        )
        drv = LiveCLIGCDriver(tiers={"azure"}, config_dirs=[cfg_dir])
        if "/subs/1/versions/0.1.0" not in drv.active_refs:
            failures.append("config in_use extraction missed ref")
        if not _matches_in_use("/subs/1/versions/0.1.0", "ra8ci-linux/0.1.0", drv.active_refs):
            failures.append("_matches_in_use false negative")

    for msg in failures:
        print(f"gc_images.py --selftest FAIL: {msg}", file=sys.stderr)
    return not failures


def _selftest_cli_guards(now: datetime) -> bool:
    """Verify CLI delete option-injection refusal, project scoping, and tier validation."""
    for bad_kwargs in (
        {"tiers": {"gcp"}, "gcp_project": ""},
        {"tiers": {"proxmox"}},
        {"tiers": {"hyperv"}},
    ):
        try:
            LiveCLIGCDriver(**bad_kwargs)  # type: ignore[arg-type]
        except GCError:
            continue
        print(
            f"gc_images.py --selftest FAIL: accepted unsafe config {bad_kwargs!r}", file=sys.stderr
        )
        return False

    live = LiveCLIGCDriver(gcp_project="ra8-ci-burst-example")
    for bad_tier, bad_id, bad_name in (
        ("azure", "-flag", "ok"),
        ("azure", "bad id", "ok"),
        ("gcp", "ok", "--project=evil"),
        ("gcp", "ok", ""),
    ):
        rec = ImageRecord(bad_tier, "linux", bad_id, bad_name, "candidate", now)
        try:
            live.delete_image(rec)
        except GCError:
            continue
        print(f"gc_images.py --selftest FAIL: accepted unsafe {bad_tier} id", file=sys.stderr)
        return False

    seen: list[tuple[list[str], object]] = []

    def _fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.append((argv, kwargs.get("timeout")))
        return subprocess.CompletedProcess(argv, 0, "", "")

    with (
        patch.object(shutil, "which", return_value="/usr/bin/gcloud"),
        patch.object(subprocess, "run", side_effect=_fake_run),
    ):
        live.delete_image(ImageRecord("gcp", "linux", "self-1", "ra8-img-1", "candidate", now))
    if (
        not seen
        or seen[0][1] != CLI_TIMEOUT_SECONDS
        or "--" not in seen[0][0]
        or "--project=ra8-ci-burst-example" not in seen[0][0]
    ):
        print(f"gc_images.py --selftest FAIL: unexpected delete argv {seen!r}", file=sys.stderr)
        return False
    return _selftest_in_use_and_fail_loud()


def _selftest() -> int:
    manifest = manifest_check.load_manifest(DEFAULT_MANIFEST)
    retention = manifest["retention"]
    if not isinstance(retention, dict):
        return 1
    keep = int(retention["keep_promoted_generations"])
    cand_hours = int(retention["candidate_max_age_hours"])
    now = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)

    records = [
        ImageRecord(
            "azure",
            "linux",
            "az-lin-0.0.1",
            "0.0.1",
            "promoted",
            now - timedelta(days=30),
            1,
            pinned=True,
        ),
        ImageRecord(
            "azure", "linux", "az-lin-0.1.0", "0.1.0", "promoted", now - timedelta(days=20), 2
        ),
        ImageRecord(
            "azure", "linux", "az-lin-0.1.1", "0.1.1", "promoted", now - timedelta(days=10), 3
        ),
        ImageRecord(
            "azure", "linux", "az-lin-0.1.2", "0.1.2", "promoted", now - timedelta(days=1), 4
        ),
        ImageRecord(
            "azure",
            "linux",
            "az-lin-cand-old",
            "0.1.3-cand",
            "candidate",
            now - timedelta(hours=36),
            5,
        ),
        ImageRecord(
            "azure",
            "linux",
            "az-lin-cand-new",
            "0.1.4-cand",
            "candidate",
            now - timedelta(hours=2),
            6,
        ),
        ImageRecord("gcp", "linux", "gcp-lin-v1", "v1", "promoted", now - timedelta(days=15), 1),
        ImageRecord("gcp", "linux", "gcp-lin-v2", "v2", "promoted", now - timedelta(days=2), 2),
        ImageRecord(
            "proxmox",
            "windows",
            "pve-win-1",
            "9010",
            "promoted",
            now - timedelta(days=40),
            1,
            in_use=True,
        ),
        ImageRecord(
            "proxmox", "windows", "pve-win-2", "9011", "promoted", now - timedelta(days=20), 2
        ),
        ImageRecord(
            "proxmox", "windows", "pve-win-3", "9012", "promoted", now - timedelta(days=5), 3
        ),
        ImageRecord(
            "proxmox", "windows", "pve-win-4", "9013", "promoted", now - timedelta(days=1), 4
        ),
        ImageRecord(
            "hyperv", "linux", "hv-lin-1", "gen1.vhdx", "promoted", now - timedelta(days=30), 1
        ),
        ImageRecord(
            "hyperv", "linux", "hv-lin-2", "gen2.vhdx", "promoted", now - timedelta(days=10), 2
        ),
        ImageRecord(
            "hyperv", "linux", "hv-lin-3", "gen3.vhdx", "promoted", now - timedelta(days=1), 3
        ),
    ]

    drv_dry = _StubGCDriver(records)
    dry_res = run_gc(
        drv_dry,
        keep_promoted=keep,
        candidate_max_age_hours=cand_hours,
        apply=False,
        now=now,
    )
    if drv_dry.deleted or dry_res["to_delete"] != EXPECTED_DRY_RUN_DELETIONS:
        print(f"gc_images.py --selftest FAIL (dry-run): {dry_res}", file=sys.stderr)
        return 1

    drv_apply = _StubGCDriver(records)
    apply_res = run_gc(
        drv_apply,
        keep_promoted=keep,
        candidate_max_age_hours=cand_hours,
        apply=True,
        now=now,
    )
    expected_deleted = {"az-lin-0.1.0", "az-lin-cand-old", "pve-win-2", "hv-lin-1"}
    deleted_out = apply_res["deleted"]
    if set(drv_apply.deleted) != expected_deleted or (
        not isinstance(deleted_out, list) or set(deleted_out) != expected_deleted
    ):
        print(
            f"gc_images.py --selftest FAIL (apply): got {drv_apply.deleted}, "
            f"expected {sorted(expected_deleted)}",
            file=sys.stderr,
        )
        return 1

    if not _selftest_cli_guards(now):
        return 1
    print("gc_images.py --selftest: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for stale golden/candidate image garbage collection."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument(
        "--keep-promoted",
        type=int,
        default=0,
        help="Override keep_promoted_generations",
    )
    parser.add_argument(
        "--candidate-max-age-hours",
        type=int,
        default=0,
        help="Override candidate TTL hours",
    )
    parser.add_argument("--tier", action="append", default=[], help="Restrict to tier(s)")
    parser.add_argument(
        "--gcp-project",
        default="",
        help="Explicit GCP project ID (required when targeting the gcp tier)",
    )
    parser.add_argument(
        "--azure-rg",
        default="rg-ra8ci-images",
        help="Azure resource group containing the Compute Gallery",
    )
    parser.add_argument(
        "--azure-gallery",
        default="ra8ci_gallery",
        help="Azure Compute Gallery name",
    )
    parser.add_argument(
        "--config-dir",
        action="append",
        type=Path,
        default=[],
        help="Directory of controller JSON configs scanned for in_use image refs",
    )
    parser.add_argument(
        "--active-ref",
        action="append",
        default=[],
        help="Additional image ID or name currently in use (never deleted)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Delete matched stale images (default dry-run)",
    )
    parser.add_argument("--selftest", action="store_true", help="Run offline retention selftests")
    args = parser.parse_args(argv)

    if args.selftest:
        return _selftest()

    manifest = manifest_check.load_manifest(args.manifest)
    retention = manifest["retention"]
    if not isinstance(retention, dict):
        return 2
    keep = args.keep_promoted or int(retention["keep_promoted_generations"])
    ttl = args.candidate_max_age_hours or int(retention["candidate_max_age_hours"])
    tiers = set(args.tier) if args.tier else None
    if tiers is None and not args.gcp_project.strip():
        sys.stderr.write(
            "gc_images.py: note -- skipping gcp tier because --gcp-project was not provided "
            "(scanning azure tier only).\n"
        )
    try:
        driver = LiveCLIGCDriver(
            GCDriverConfig(
                tiers=tiers,
                gcp_project=args.gcp_project,
                azure_rg=args.azure_rg,
                azure_gallery=args.azure_gallery,
                active_refs=set(args.active_ref),
                config_dirs=list(args.config_dir),
            )
        )
        result = run_gc(
            driver,
            keep_promoted=keep,
            candidate_max_age_hours=ttl,
            apply=bool(args.apply),
        )
    except GCError as exc:
        sys.stderr.write(f"gc_images.py: ERROR -- {exc}\n")
        return 1
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
