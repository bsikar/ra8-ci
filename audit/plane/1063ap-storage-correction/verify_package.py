"""Exact flat package membership and SHA-256 verification; never imports runtime."""

from __future__ import annotations

import json
from pathlib import Path

from plan_v3 import TIB, capacity, plan, policy
from trusted_fs import Directory, require, sha

HASH_LENGTH = 64
HERE = Path(__file__).resolve().parent


def verify(root: Path = HERE, protected: Directory | None = None) -> str:
    """Reject missing, extra, symlinked or modified package members."""
    root = Path(root)
    read = protected.read if protected else lambda name: (root / name).read_bytes()
    raw = read("SHA256SUMS.json")
    seal = sha(raw)
    require(read("MANIFEST.sha256").decode("ascii").strip() == seal, "manifest seal")
    manifest = json.loads(raw)
    require(type(manifest) is dict and manifest, "manifest map")
    names = set()
    for entry in root.iterdir():
        require(not entry.is_symlink() and entry.is_file(), "flat regular package only")
        names.add(entry.name)
    require(
        names == set(manifest) | {"SHA256SUMS.json", "MANIFEST.sha256"}, "exact package membership"
    )
    for name, want in manifest.items():
        require(
            type(name) is str
            and "/" not in name
            and "\\" not in name
            and name not in ("", ".", "..", "SHA256SUMS.json", "MANIFEST.sha256"),
            "manifest name",
        )
        require(
            type(want) is str and len(want) == HASH_LENGTH and sha(read(name)) == want,
            "payload hash: " + name,
        )
    lock = json.loads(read("source-lock.json"))
    require(
        lock["runtime_sha256"]
        == {name: want for name, want in manifest.items() if name.endswith(".py")},
        "complete runtime source lock",
    )
    require(
        json.loads(read("review-plans.v3.UNAPPLIED.json"))
        == {phase: plan(phase) for phase in ("nas-dataset", "nas-export")},
        "rendered plan equivalence",
    )
    require(
        json.loads(read("db-bucket-policy.v3.UNAPPLIED.json")) == policy(),
        "rendered policy equivalence",
    )
    require(
        json.loads(read("capacity-budgets.json")) == capacity(27 * TIB),
        "rendered capacity budget equivalence",
    )
    return seal


if __name__ == "__main__":
    print(json.dumps({"package_sha256": verify(), "live_acceptance": False}))
