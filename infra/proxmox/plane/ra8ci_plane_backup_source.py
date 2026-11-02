"""Protected read-only S3 export inputs and pinned, bounded version retrieval."""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import hmac
import http.client
import json
import os
import re
import ssl
import stat
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import quote, urlencode

from ra8ci_plane_state import safe_path, validate_endpoint

MAX_OBJECT = 32 * 1024 * 1024
MAX_RESPONSE = MAX_OBJECT
MAX_VERSIONS = 4096
MAX_KEYS = 64
MAX_TOTAL = 256 * 1024 * 1024
PRIVATE_MODE = 0o600
HTTP_OK = 200
MAX_VERSION_ID = 1024
MAX_CONFIG = 65536


class BackupError(Exception):
    """Fixed operator diagnostics, safe to print without source exception details."""


def require(condition: object, message: str) -> None:
    """Use explicit checks that remain active with Python optimization enabled."""
    if not condition:
        raise BackupError(message)


def private_path(path: Path, *, directory: bool = False) -> None:
    """Require pre-provisioned private files/directories owned by the job identity."""
    safe_path(path)
    info = path.lstat()
    expected = 0o700 if directory else PRIVATE_MODE
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode), "private input has wrong file type")
    require(info.st_uid == os.geteuid(), "private input has wrong owner")
    require(stat.S_IMODE(info.st_mode) == expected, "private input has unsafe mode")
    for ancestor in path.parents:
        info = ancestor.stat()
        require(info.st_uid in (0, os.geteuid()), "untrusted path ancestor")
        require(not info.st_mode & 0o022, "writable path ancestor")


def validate_keys(keys: object) -> tuple[str, ...]:
    """Permit reviewed literal state paths only, excluding probe and lock namespaces."""
    require(isinstance(keys, (list, tuple)) and 0 < len(keys) <= MAX_KEYS, "invalid key selection")
    for key in keys:
        require(isinstance(key, str), "invalid state key")
        require(re.fullmatch(r"[A-Za-z0-9_./-]{1,512}\.tfstate", key), "invalid state key")
        require(all(part not in ("", ".", "..") for part in key.split("/")), "unsafe state key")
        require(
            not re.search(r"probe|selftest|tflock", key, re.IGNORECASE), "probe or lock key denied"
        )
    require(len(set(keys)) == len(keys), "duplicate state key")
    return tuple(sorted(keys))


@dataclasses.dataclass(frozen=True, repr=False)
class Config:
    """Runtime-only site inputs; intentionally has no administrative credential fields."""

    endpoint: str
    ca: Path
    bucket: str
    region: str
    access_key: str
    secret_key: str
    keys: tuple[str, ...]
    recipient: str
    mountpoint: Path
    mount_source: str
    mount_fs: str
    mount_root: str
    repository: Path
    series: str
    age_binary: Path
    age_sha256: str
    identity_role: str

    def __post_init__(self) -> None:
        """Reject ambiguous/injectable inputs before any transport or filesystem mutation."""
        validate_endpoint(self.endpoint)
        require(self.endpoint.startswith("https://"), "backup requires HTTPS")
        require(re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", self.bucket), "invalid bucket")
        require(re.fullmatch(r"[a-z0-9-]{1,64}", self.region), "invalid region")
        for token in (self.access_key, self.secret_key):
            require(re.fullmatch(r"[A-Za-z0-9_+/=.-]{1,256}", token), "invalid credential")
        require(self.identity_role == "backup-read-only", "dedicated read-only identity required")
        require(self.keys == validate_keys(self.keys), "keys must be unique and sorted")
        require(
            re.fullmatch(r"age1[023456789acdefghjklmnpqrstuvwxyz]{58}", self.recipient),
            "native age public recipient required",
        )
        require(re.fullmatch(r"[a-z][a-z0-9-]{0,31}", self.series), "invalid series")
        require(re.fullmatch(r"[a-f0-9]{64}", self.age_sha256), "invalid age binary pin")
        require(self.mount_fs in ("nfs", "nfs4", "cifs"), "approved network filesystem required")
        for value in (self.mount_source, self.mount_root):
            require(bool(value) and not any(c.isspace() for c in value), "invalid mount identity")
        for path in (self.ca, self.mountpoint, self.repository, self.age_binary):
            safe_path(path)
        require(self.mountpoint in self.repository.parents, "repository must be below mount")


def load_config(path: Path) -> Config:
    """Load one private JSON file; unknown fields and non-string values fail closed."""
    private_path(path)
    require(path.stat().st_size <= MAX_CONFIG, "configuration exceeds bound")
    data = json.loads(path.read_bytes())
    require(isinstance(data, dict), "invalid configuration")
    require(
        set(data) == {f.name for f in dataclasses.fields(Config)}, "invalid configuration fields"
    )
    for name, value in data.items():
        if name != "keys":
            require(isinstance(value, str), "invalid configuration value")
    data["keys"] = validate_keys(data["keys"])
    for name in ("ca", "mountpoint", "repository", "age_binary"):
        data[name] = Path(data[name])
    config = Config(**data)
    private_path(config.ca)
    return config


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Prevent signed requests being redirected to another origin or cleartext."""

    def redirect_request(self, *_args: object, **_kwargs: object) -> None:
        """Let urllib fail rather than following any redirect."""
        return


class S3:
    """GET-only SigV4 client with explicit CA and no ambient proxy or credential chain."""

    def __init__(self, config: Config) -> None:
        """Do not retain a repr-visible credential object outside protected configuration."""
        self.config = config
        context = ssl.create_default_context(cafile=str(config.ca))
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=context),
            NoRedirect(),
        )

    def get(self, key: str = "", query: dict[str, str] | None = None) -> bytes:
        """Read a bounded response, checking status, length and TLS/transport failures."""
        config = self.config
        path = "/" + config.bucket + ("/" + quote(key, safe="/~") if key else "")
        pairs = sorted((quote(k, safe="~"), quote(v, safe="~")) for k, v in (query or {}).items())
        search = "&".join(f"{k}={v}" for k, v in pairs)
        url = config.endpoint + path + ("?" + search if search else "")
        headers = sign(config, path, search)
        request = urllib.request.Request(url, headers=headers, method="GET")  # noqa: S310 -- Config requires HTTPS origin, key and query are percent-encoded
        try:
            with self.opener.open(request, timeout=45) as response:
                require(response.status == HTTP_OK, "S3 request failed")
                body = response.read(MAX_RESPONSE + 1)
                require(len(body) <= MAX_RESPONSE, "S3 response exceeds bound")
                if query and "versionId" in query:
                    require(
                        response.headers.get("x-amz-version-id") == query["versionId"],
                        "S3 returned wrong pinned version",
                    )
                length = response.headers.get("Content-Length")
                require(length is None or int(length) == len(body), "partial S3 response")
                return body
        except (OSError, ValueError, urllib.error.URLError, http.client.HTTPException):
            message = "S3 transport, authentication or TLS failure"
            raise BackupError(message) from None


def sign(config: Config, path: str, query: str) -> dict[str, str]:
    """Sign the exact percent-encoded GET target; credentials never enter argv or logs."""
    now = dt.datetime.now(dt.UTC)
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    host = urllib.parse.urlsplit(config.endpoint).netloc
    empty_hash = hashlib.sha256(b"").hexdigest()
    names = "host;x-amz-content-sha256;x-amz-date"
    canonical_headers = f"host:{host}\nx-amz-content-sha256:{empty_hash}\nx-amz-date:{stamp}\n"
    canonical = f"GET\n{path}\n{query}\n{canonical_headers}\n{names}\n{empty_hash}"
    scope = f"{day}/{config.region}/s3/aws4_request"
    to_sign = (
        f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    )
    key = ("AWS4" + config.secret_key).encode()
    for part in (day, config.region, "s3", "aws4_request"):
        key = hmac.digest(key, part.encode(), "sha256")
    signature = hmac.new(key, to_sign.encode(), "sha256").hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={config.access_key}/{scope}, "
    auth += f"SignedHeaders={names}, Signature={signature}"
    return {
        "Host": host,
        "X-Amz-Date": stamp,
        "X-Amz-Content-Sha256": empty_hash,
        "Authorization": auth,
    }


@dataclasses.dataclass(frozen=True, order=True)
class Version:
    """Immutable identity including deletion markers and current-version designation."""

    key: str
    version: str
    latest: bool
    deleted: bool
    modified: str


def validate_modified(value: object) -> str:
    """Require UTC modification time so historical versions remain identifiable by time."""
    require(
        isinstance(value, str)
        and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value),
        "invalid version modification time",
    )
    dt.datetime.fromisoformat(value)
    return value


def parse_page(body: bytes, key: str) -> tuple[list[Version], dict[str, str]]:
    """Validate one ListObjectVersions page, including continuation markers."""
    require(b"<!" not in body, "XML declarations/entities denied")
    try:
        root = ET.fromstring(body)  # noqa: S314 -- bounded TLS response; DTD/entities rejected above
    except ET.ParseError:
        message = "malformed version listing"
        raise BackupError(message) from None
    require(root.tag.rsplit("}", 1)[-1] == "ListVersionsResult", "invalid version listing")
    require(root.findtext("{*}Prefix") == key, "listing prefix mismatch")
    truncated = root.findtext("{*}IsTruncated")
    require(truncated in ("true", "false"), "missing pagination status")
    result = []
    for item in root:
        tag = item.tag.rsplit("}", 1)[-1]
        if tag not in ("Version", "DeleteMarker"):
            continue
        item_key = item.findtext("{*}Key")
        require(isinstance(item_key, str) and item_key.startswith(key), "out-of-prefix listing")
        if item_key != key:
            continue
        version, latest = item.findtext("{*}VersionId"), item.findtext("{*}IsLatest")
        require(
            bool(version) and version != "null" and len(version) <= MAX_VERSION_ID,
            "unpinned version",
        )
        require(latest in ("true", "false"), "missing latest designation")
        modified = validate_modified(item.findtext("{*}LastModified"))
        result.append(Version(key, version, latest == "true", tag == "DeleteMarker", modified))
    markers = {}
    if truncated == "true":
        for field, parameter in (
            ("NextKeyMarker", "key-marker"),
            ("NextVersionIdMarker", "version-id-marker"),
        ):
            value = root.findtext("{*}" + field)
            require(bool(value), "missing pagination marker")
            markers[parameter] = value
    return result, markers


def versions(client: S3, keys: tuple[str, ...]) -> list[Version]:
    """Enumerate every exact-key version with bounded pages and cycle detection."""
    result = []
    for key in keys:
        markers: dict[str, str] = {}
        seen = set()
        for _ in range(MAX_VERSIONS):
            page, following = parse_page(
                client.get(query={"versions": "", "prefix": key, **markers}), key
            )
            result.extend(page)
            require(len(result) <= MAX_VERSIONS, "version count exceeds bound")
            if not following:
                break
            token = urlencode(sorted(following.items()))
            require(token not in seen, "pagination cycle")
            seen.add(token)
            markers = following
        else:
            require(condition=False, message="pagination exceeds bound")
        selected = [item for item in result if item.key == key]
        require(
            selected and sum(v.latest for v in selected) == 1,
            "missing or ambiguous current version",
        )
        require(not next(v for v in selected if v.latest).deleted, "current state is deleted")
    require(len({(v.key, v.version) for v in result}) == len(result), "duplicate version identity")
    return sorted(result)
