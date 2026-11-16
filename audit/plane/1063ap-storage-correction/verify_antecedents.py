"""Check the named public artifact surface; never inspect credentials or journals."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from trusted_fs import require, sha
from verify_package import HERE

LOCAL_PREDECESSORS = {
    "1063ak-storage-correction",
    "1063al-independent-review",
    "1063am-storage-correction",
    "1063an-independent-review",
    "1063ao-readonly-nfs-inspection",
    "1063aq-readonly-collector-validation",
}


def verify_seal(base: Path, actual: dict) -> None:
    """Verify either preserved manifest-seal encoding against the actual payload map."""
    manifest = (base / "SHA256SUMS.json").read_bytes()
    if (base / "MANIFEST.sha256").is_file():
        require(
            (base / "MANIFEST.sha256").read_text().strip() == sha(manifest),
            "predecessor manifest seal",
        )
    else:
        require(
            json.loads((base / "SHA256SUMS.seal.json").read_bytes())
            == {"SHA256SUMS.json": sha(manifest)},
            "predecessor JSON seal",
        )
    for member, want in json.loads(manifest).items():
        require(actual[member] == want, "predecessor payload seal")


def verify(root: Path, local_root: Path | None = None) -> dict[str, int]:
    """Require exact historical membership and byte hashes without resetting source HEAD."""
    baseline = json.loads((HERE / "antecedents.json").read_bytes())
    counts = {}
    for name, expected in baseline.items():
        require(
            name
            in {
                "1063ai-db-storage-preparation",
                "1063ai-final-acceptance",
                "1063aj-nas-storage-correction",
            },
            "named public predecessor only",
        )
        base = root / name
        actual = {}
        for path in base.rglob("*"):
            require(not path.is_symlink(), "antecedent symlink")
            if path.is_file():
                actual[path.relative_to(base).as_posix()] = sha(path.read_bytes())
        require(actual == expected, "antecedent membership or byte drift: " + name)
        if name != "1063aj-nas-storage-correction":
            verify_seal(base, actual)
        counts[name] = len(actual)
    if local_root is not None:
        previous = json.loads((HERE / "previous-local-artifacts.json").read_bytes())
        for name, expected in previous.items():
            require(
                name in LOCAL_PREDECESSORS,
                "named local predecessor only",
            )
            base = local_root / name
            actual = {}
            for path in base.rglob("*"):
                require(not path.is_symlink(), "local predecessor symlink")
                if path.is_file():
                    actual[path.relative_to(base).as_posix()] = sha(path.read_bytes())
            require(actual == expected, "local predecessor byte or membership drift: " + name)
            verify_seal(base, actual)
            counts[name] = len(actual)
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--local-root", type=Path)
    args = parser.parse_args()
    print(
        json.dumps(
            {
                "preserved": verify(args.root, args.local_root),
                "local_predecessors_checked": args.local_root is not None,
                "source_HEAD_checked": False,
            }
        )
    )
