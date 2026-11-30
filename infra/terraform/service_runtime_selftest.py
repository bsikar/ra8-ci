# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
"""Offline service contract tests; external tools and POSIX metadata are mocked."""

from __future__ import annotations

import argparse
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Iterator
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parent))
import service_runtime as runtime

SOURCE: Path
SCRATCH: Path
ENCRYPTION_TARGETS = 2


@contextmanager
def rejected(exception: type | tuple) -> Iterator[None]:
    """Require a refusal without a third-party test dependency."""
    try:
        yield
    except exception:
        return
    runtime.require(condition=False, message="expected fixture rejection")


class RuntimeTests(unittest.TestCase):
    """No live processes, APIs, credential files or sockets are used."""

    def setUp(self) -> None:
        """Create only inert fixtures under the caller's scratch directory."""
        self.temporary = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "repo/infra/terraform/environments/ra8ci-service"
        self.root.mkdir(parents=True)
        original = SOURCE / "infra/terraform/environments/ra8ci-service"
        for name in ("main.tf", "provider.tf", "variables.tf", "outputs.tf", ".terraform.lock.hcl"):
            candidate = Path(__file__).parent / "environments/ra8ci-service" / name
            shutil.copyfile(candidate if candidate.exists() else original / name, self.root / name)
        candidate = Path(__file__).parent / "environments/ra8ci-service/versions.tf"
        shutil.copyfile(candidate, self.root / "versions.tf")
        self.work = self.base / "runtime"
        self.work.mkdir()
        self.config = dict.fromkeys(runtime.FIELDS, "fixture-only")
        self.config.update(
            {
                "openbao_address": "https://bao.example.invalid",
                "s3_endpoint": "https://state.example.invalid",
                "s3_bucket": "fixture-state",
                "s3_region": "fixture-region",
                "state_passphrase": "fixture-only-material-" * 3,
                "runtime_directory": str(self.work),
                "variables": {},
            }
        )

    def execute(self, operation: str = "validate", *, fail: str = "") -> list:
        """Exercise real staging and cleanup around controlled child outcomes."""
        calls = []

        def child(_binary: Path, args: list, root: Path, env: dict) -> None:
            calls.append(
                (args, dict(env), json.loads((root / "backend.tfbackend.json").read_text()))
            )
            runtime.require(
                self.config["state_passphrase"] not in " ".join(args), "fixture assertion failed"
            )
            runtime.require("TF_LOG" not in env, "fixture assertion failed")
            runtime.require("TF_CLI_ARGS" not in env, "fixture assertion failed")
            runtime.require(env["TF_WORKSPACE"] == "default", "fixture assertion failed")
            runtime.require(not (root / "override.tf").exists(), "fixture assertion failed")
            if args[0] == fail:
                runtime.require(condition=False, message="fixture child failed")
            if args[0] == "plan":
                (root / "review.tfplan").write_bytes(b"inert-plan-fixture")

        with (
            patch.object(runtime, "protected_path", side_effect=lambda value, **_kw: Path(value)),
            patch.object(runtime, "verify_version"),
            patch.object(runtime, "run_child", child),
            patch.object(
                runtime, "proxmox_token", return_value="ra8ci-service@pve!development=inert"
            ),
            patch.dict(os.environ, {"TF_LOG": "TRACE", "TF_CLI_ARGS": "-backend=false"}),
        ):
            runtime.execute(self.config, self.root, operation)
        return calls

    def test_isolation_and_plan_publication(self) -> None:
        """Dedicated values win over ambient values and local override files."""
        (self.root / "override.tf").write_text("invalid override")
        self.config["variables"] = {"service_enabled": True}
        calls = self.execute("plan")
        runtime.require(
            [call[0][0] for call in calls] == ["init", "validate", "plan"],
            "fixture assertion failed",
        )
        for args, env, backend in calls:
            runtime.require(
                backend["key"] == "ra8ci-service/development.tfstate", "fixture assertion failed"
            )
            runtime.require(backend["use_lockfile"], "fixture assertion failed")
            runtime.require(
                not any(k.startswith("TF_VAR_openbao_") for k in env), "Bao inputs leaked"
            )
            runtime.require(env["TF_VAR_start_after_review"] == "false", "fixture assertion failed")
            runtime.require(
                env["TF_VAR_proxmox_api_token"]
                == ("ra8ci-service@pve!development=inert" if args[0] == "plan" else ""),
                "token supplied outside plan",
            )
        runtime.require(
            [path.name for path in self.work.iterdir()] == ["review.tfplan"],
            "fixture assertion failed",
        )
        with rejected(ValueError):
            self.execute("plan")

    def test_exact_kv_login_without_token_introspection(self) -> None:
        """A policy denying lookup-self still resolves through two permitted paths."""
        calls = []

        def request(_config: dict, path: str, body: dict | None = None, token: str = "") -> dict:
            calls.append((path, body, token))
            if path == "auth/approle/login":
                return {"auth": {"client_token": "inert-batch-token"}}
            runtime.require(path == "kv/data/" + runtime.PROXMOX_KV_PATH, "lookup-self denied")
            runtime.require(token == calls[0][2] or token.endswith("batch-token"), "wrong reader")
            return {"data": {"data": {"api_token": runtime.PROXMOX_IDENTITY + "=inert"}}}

        with patch.object(runtime, "credential_json", side_effect=request):
            value = runtime.proxmox_token(self.config)
        runtime.require(value == runtime.PROXMOX_IDENTITY + "=inert", "wrong token")
        runtime.require(
            len(calls) == len(["login", "exact-read"])
            and calls[0][1]
            == {"role_id": self.config["role_id"], "secret_id": self.config["secret_id"]},
            "login contract changed",
        )

    def test_credential_identity_and_response_refusals(self) -> None:
        """Foreign, missing and malformed token data never reaches a child."""
        for value in (
            "foreign@pve!token=inert",
            runtime.PROXMOX_IDENTITY + "=",
            "bad token",
            None,
        ):
            responses = [
                {"auth": {"client_token": "batch"}},
                {"data": {"data": {"api_token": value}}},
            ]
            with (
                patch.object(runtime, "credential_json", side_effect=responses),
                rejected(ValueError),
            ):
                runtime.proxmox_token(self.config)
        for response in ({}, {"auth": {}}, {"auth": {"client_token": "bad token"}}):
            with (
                patch.object(runtime, "credential_json", return_value=response),
                rejected((KeyError, ValueError)),
            ):
                runtime.proxmox_token(self.config)

    def test_credential_https_bounds_and_denial(self) -> None:
        """Verified TLS, disabled proxies, no redirects and bounded JSON are enforced."""
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.read.return_value = b'{"auth":{"client_token":"fixture"}}'
        opener = MagicMock()
        opener.open.return_value = response
        with (
            patch.object(
                runtime.ssl, "create_default_context", return_value="verified-context"
            ) as tls,
            patch.object(runtime, "build_opener", return_value=opener) as build,
        ):
            result = runtime.credential_json(self.config, "auth/approle/login", {"inert": "input"})
            tls.assert_called_once_with(cafile=self.config["ca_file"])
            runtime.require(build.call_args.args[0].proxies == {}, "proxy enabled")
            runtime.require(result == json.loads(response.read.return_value), "response changed")
            request = opener.open.call_args.args[0]
            runtime.require(request.full_url.endswith("/v1/auth/approle/login"), "wrong endpoint")
            runtime.require(request.method == "POST", "wrong login method")
            response.read.assert_called_once_with(runtime.MAX_CONFIG_BYTES + 1)
            response.read.return_value = b"x" * (runtime.MAX_CONFIG_BYTES + 1)
            with rejected(ValueError):
                runtime.credential_json(self.config, "auth/approle/login", {})
            opener.open.side_effect = HTTPError("inert", 403, "denied", {}, None)
            with rejected(ValueError):
                runtime.credential_json(self.config, "kv/data/" + runtime.PROXMOX_KV_PATH)
        with patch.object(runtime, "build_opener") as build, rejected(ValueError):
            runtime.credential_json(self.config, "auth/token/lookup-self")
        build.assert_not_called()
        runtime.require(runtime.NoRedirect().redirect_request() is None, "redirect accepted")

    def test_credentials_absent_from_init_and_files(self) -> None:
        """Resolver failure prevents plan, and cleanup discards its private staging."""
        calls = []
        with (
            patch.object(runtime, "protected_path", side_effect=lambda p, **_k: Path(p)),
            patch.object(runtime, "verify_version"),
            patch.object(
                runtime, "run_child", side_effect=lambda _b, args, _p, _e: calls.append(args[0])
            ),
            patch.object(runtime, "proxmox_token", side_effect=ValueError("refused")),
            rejected(ValueError),
        ):
            runtime.execute(self.config, self.root, "plan")
        runtime.require(calls == ["init", "validate"], "failure reached planning")
        runtime.require(not list(self.work.iterdir()), "private staging retained")

    def test_cleanup_each_failure(self) -> None:
        """Failed init, validation and planning leave no private staging files."""
        for operation in ("init", "validate", "plan"):
            with self.subTest(operation=operation), rejected(ValueError):
                self.execute("plan", fail=operation)
            runtime.require(list(self.work.iterdir()) == [], "fixture assertion failed")

    def test_runtime_inside_checkout_refused(self) -> None:
        """Generated backend caches and plans cannot be placed under the checkout."""
        self.config["runtime_directory"] = str(self.root)
        with rejected(ValueError):
            self.execute()

    def test_validate_cleanup(self) -> None:
        """Successful validation retains neither backend cache nor temporary inputs."""
        self.execute()
        runtime.require(list(self.work.iterdir()) == [], "fixture assertion failed")

    def test_missing_empty_wrong_inputs(self) -> None:
        """Every required field fails closed before staging or invoking a child."""
        for field in runtime.FIELDS:
            for value in (None, "", "\n", [], 12):
                config = dict(self.config)
                config[field] = value
                with self.subTest(field=field, value=value), rejected(ValueError):
                    runtime.validate_config(config, self.root)
            config = dict(self.config)
            del config[field]
            with rejected(ValueError):
                runtime.validate_config(config, self.root)

    def test_invalid_origins_key_and_variable_overrides(self) -> None:
        """Reject insecure origins, short keys and selection/encryption overrides."""
        for value in (
            "http://example.invalid",
            "https://user:pass@example.invalid",
            "https://@example.invalid",
            "https://example.invalid?",
            "https://exa mple.invalid",
            "https://example.invalid\\alternate",
            "https://example.invalid:invalid",
            "https://example.invalid/path",
            "https://example.invalid?x=1",
        ):
            with rejected(ValueError):
                runtime.https_origin(value)
        for key in (*runtime.RESERVED, "unknown_variable"):
            config = dict(self.config, variables={key: "override"})
            with rejected(ValueError):
                runtime.validate_config(config, self.root)
        with rejected(ValueError):
            runtime.validate_config(dict(self.config, state_passphrase=str(1)), self.root)
        with rejected(ValueError):
            runtime.unique_object([("role_id", "a"), ("role_id", "b")])

    def test_unsupported_operations(self) -> None:
        """No mutation, arbitrary arguments or saved-plan apply path exists."""
        for operation in ("apply", "destroy", "init", "import", "plan -var=x", "show"):
            with rejected(ValueError):
                runtime.execute(self.config, self.root, operation)

    def test_ambient_overrides_refused(self) -> None:
        """A competing credential or configuration source is a refusal, even empty."""
        for name in (
            "TF_CLI_ARGS_init",
            "TF_ENCRYPTION",
            "TF_VAR_openbao_secret_id",
            "TF_LOG",
            "TF_DATA_DIR",
            "TF_WORKSPACE",
            "TOFU_ENCRYPTION",
            "AWS_PROFILE",
            "AWS_ACCESS_KEY_ID",
            "VAULT_TOKEN",
            "VAULT_SKIP_VERIFY",
            "BAO_TOKEN",
            "PROXMOX_VE_INSECURE",
            "https_proxy",
            "LD_PRELOAD",
            "SSL_CERT_FILE",
            "RA8_TERRAFORM_CREDENTIALS",
            "RA8_OPENBAO_ENV",
        ):
            with patch.dict(os.environ, {name: ""}, clear=True), rejected(ValueError):
                runtime.reject_ambient()
        with patch.dict(os.environ, {"RA8_SERVICE_RUNTIME_CONFIG": "explicit"}, clear=True):
            runtime.reject_ambient()

    def test_non_json_and_malformed_inputs(self) -> None:
        """Duplicate, nonfinite, truncated and unexpected inputs cannot become config."""
        for raw in ("{", '{"role_id":"a","role_id":"b"}', '{"variables":{"cores":NaN}}'):
            with rejected(ValueError):
                json.loads(
                    raw,
                    object_pairs_hook=runtime.unique_object,
                    parse_constant=runtime.invalid_constant,
                )
        for value in ([], None, {**self.config, "extra": "value"}):
            with rejected(ValueError):
                runtime.validate_config(value, self.root)
        with rejected(ValueError):
            runtime.validate_config(
                {**self.config, "variables": {"cores": float("inf")}}, self.root
            )

    def test_staging_encryption_and_no_credentials(self) -> None:
        """Staging retains enforced state/plan encryption and contains no secrets."""
        stage = self.base / "stage"
        stage.mkdir()
        runtime.prepare_root(self.config, self.root, stage)
        versions = (stage / "versions.tf").read_text()
        runtime.require(
            versions.count("enforced = true") == ENCRYPTION_TARGETS, "fixture assertion failed"
        )
        runtime.require('backend "s3" {}' in versions, "fixture assertion failed")
        contents = "".join(item.read_text() for item in stage.iterdir())
        runtime.require(self.config["state_passphrase"] not in contents, "fixture assertion failed")
        runtime.require(
            "access_key" not in (stage / "backend.tfbackend.json").read_text(),
            "fixture assertion failed",
        )

    def test_version_failure_cleanup(self) -> None:
        """An incompatible tool leaves no staging material or published plan."""
        with (
            patch.object(runtime, "protected_path", side_effect=lambda value, **_kw: Path(value)),
            patch.object(runtime, "verify_version", side_effect=ValueError("incompatible")),
            patch.object(runtime, "run_child") as child,
            rejected(ValueError),
        ):
            runtime.execute(self.config, self.root, "plan")
        child.assert_not_called()
        runtime.require(list(self.work.iterdir()) == [], "fixture assertion failed")

    def test_wrapper_guard_and_legacy_preservation(self) -> None:
        """Service dispatch precedes credential reads and leaves legacy body intact."""
        wrapper = (Path(__file__).parent / "run-with-openbao.sh").read_text()
        original = (SOURCE / "infra/terraform/run-with-openbao.sh").read_text()
        legacy = original[original.index('operator_home="') :]
        runtime.require(wrapper.endswith(legacy), "legacy wrapper changed")
        runtime.require(
            wrapper.index("service_runtime.py") < wrapper.index('operator_home="'),
            "service dispatched after shared inputs",
        )
        # Load the candidate checker with its unchanged dependencies from source.
        sys.path.insert(0, str(SOURCE / "scripts/checks"))
        checker = Path(__file__).parents[2] / "scripts/checks/check_shebangs.py"
        spec = importlib.util.spec_from_file_location("service_guard_check", checker)
        module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {spec.name: module}):
            spec.loader.exec_module(module)
        with patch.object(module, "_single_outer_if", return_value=True):
            rel = "infra/terraform/run-with-openbao.sh"
            runtime.require(not module.privileged_body_findings(rel, wrapper), "guard rejected")
            weakened = wrapper.replace(
                '[[ "${RA8_TOFU_ENV:-lab}" != ra8ci-service || "$-" != *[xv]* ]] || exit 1', ":"
            )
            runtime.require(
                bool(module.privileged_body_findings(rel, weakened)), "weak guard accepted"
            )

    def test_version_before_credentials(self) -> None:
        """The version child receives no credentials and only 1.13.0 passes."""
        for version in ("1.13.0", "1.12.0", "1.13.1"):
            result = SimpleNamespace(
                returncode=0, stdout=json.dumps({"terraform_version": version})
            )
            with patch.object(runtime.subprocess, "run", return_value=result) as child:
                if version == "1.13.0":
                    runtime.verify_version(Path("tofu"), self.work)
                else:
                    with rejected(ValueError):
                        runtime.verify_version(Path("tofu"), self.work)
                runtime.require(
                    not any(
                        key.startswith(("TF_VAR_", "AWS_")) for key in child.call_args.kwargs["env"]
                    ),
                    "fixture assertion failed",
                )

    def test_private_metadata(self) -> None:
        """Check the Linux policy itself with deterministic POSIX stat records."""
        path = self.base / "input.json"
        parent = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        for mode, owner, accepted in (
            (stat.S_IFREG | 0o600, 17, True),
            (stat.S_IFREG | 0o644, 17, False),
            (stat.S_IFLNK | 0o600, 17, False),
            (stat.S_IFREG | 0o600, 18, False),
        ):
            leaf = SimpleNamespace(st_mode=mode, st_uid=owner)
            with (
                patch.object(runtime.os, "getuid", return_value=17, create=True),
                patch.object(
                    Path,
                    "lstat",
                    autospec=True,
                    side_effect=lambda item, record=leaf: record if item == path else parent,
                ),
                patch.object(Path, "stat", return_value=leaf),
            ):
                if accepted:
                    runtime.require(
                        runtime.protected_path(str(path)) == path, "fixture assertion failed"
                    )
                else:
                    with rejected(ValueError):
                        runtime.protected_path(str(path))

    def test_child_failure_redaction_and_reaping(self) -> None:
        """Child output is discarded and failures/timeouts reap the process group."""
        for outcome in (1, subprocess.TimeoutExpired("fixture", 300), KeyboardInterrupt()):
            with (
                patch.object(runtime.subprocess, "Popen") as popen,
                patch.object(runtime.os, "killpg", create=True) as kill,
                patch.object(runtime.signal, "SIGKILL", 9, create=True),
            ):
                process = popen.return_value.__enter__.return_value
                process.pid = 12345
                process.wait.side_effect = [outcome, 0]
                with rejected((ValueError, subprocess.TimeoutExpired, KeyboardInterrupt)):
                    runtime.run_child(Path("tofu"), ["validate"], self.work, {})
                runtime.require(
                    popen.call_args.kwargs["stdout"] == subprocess.DEVNULL,
                    "fixture assertion failed",
                )
                runtime.require(
                    popen.call_args.kwargs["stderr"] == subprocess.DEVNULL,
                    "fixture assertion failed",
                )
                kill.assert_called_once()

    def test_real_child_diagnostics_discarded(self) -> None:
        """Exercise real local child stdout/stderr suppression, with group cleanup mocked."""
        with (
            patch.object(runtime.os, "killpg", create=True),
            patch.object(runtime.signal, "SIGKILL", 9, create=True),
            rejected(ValueError),
        ):
            runtime.run_child(
                Path(sys.executable),
                [
                    "-c",
                    "import sys; print('fixture-private-output'); "
                    "print('fixture-private-error', file=sys.stderr); sys.exit(3)",
                ],
                self.work,
                {},
            )

    def test_cli_redacts_failure(self) -> None:
        """Even secret-bearing exceptions never reach stdout or stderr."""
        output = io.StringIO()
        with (
            patch.object(runtime.sys, "platform", "linux"),
            patch.object(runtime.sys, "argv", ["runtime", "validate"]),
            patch.object(runtime.signal, "signal"),
            patch.object(runtime.signal, "SIGHUP", 1, create=True),
            patch.object(
                runtime, "protected_path", side_effect=ValueError("fixture-private-value")
            ),
            redirect_stdout(output),
            redirect_stderr(output),
        ):
            runtime.require(runtime.main() == 1, "fixture assertion failed")
        runtime.require(
            "fixture-private-value" not in output.getvalue(), "fixture assertion failed"
        )
        runtime.require("no apply was attempted" in output.getvalue(), "fixture assertion failed")

    def test_cli_missing_and_malformed_files(self) -> None:
        """Actual file loading fails closed without executing a child or exposing input."""
        path = self.base / "input.json"
        for data in (None, '{"private-fixture":', "{}", '{"variables":{"cores":Infinity}}'):
            if data is not None:
                path.write_text(data)
            output = io.StringIO()
            with (
                patch.dict(os.environ, {"RA8_SERVICE_RUNTIME_CONFIG": str(path)}, clear=True),
                patch.object(runtime.sys, "platform", "linux"),
                patch.object(runtime.sys, "argv", ["runtime", "validate"]),
                patch.object(runtime.signal, "signal"),
                patch.object(runtime.signal, "SIGHUP", 1, create=True),
                patch.object(runtime, "protected_path", return_value=path),
                patch.object(runtime, "run_child") as child,
                redirect_stdout(output),
                redirect_stderr(output),
            ):
                runtime.require(runtime.main() == 1, "fixture assertion failed")
            child.assert_not_called()
            runtime.require("private-fixture" not in output.getvalue(), "fixture assertion failed")

    def test_interrupted_and_publication_cleanup(self) -> None:
        """Interruptions and a failed final hard link leave no staging inputs."""
        with (
            patch.object(runtime, "protected_path", side_effect=lambda value, **_kw: Path(value)),
            patch.object(runtime, "verify_version"),
            patch.object(runtime, "run_child", side_effect=KeyboardInterrupt),
            rejected(KeyboardInterrupt),
        ):
            runtime.execute(self.config, self.root, "plan")
        with patch.object(runtime.os, "link", side_effect=OSError), rejected(OSError):
            self.execute("plan")
        runtime.require(list(self.work.iterdir()) == [], "fixture assertion failed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--scratch", required=True, type=Path)
    options = parser.parse_args()
    SOURCE = options.source.resolve()
    SCRATCH = options.scratch.resolve()
    unittest.main(argv=[sys.argv[0]])
