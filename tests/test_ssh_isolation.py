from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from config.settings import CONTAINER_SSH_IDENTITY, EnvironmentTarget, load_settings, validate_settings
from src.collectors.ssh import SSHCollector, UnsafeCommandError, build_ssh_argv

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def target(tmp_path: Path) -> EnvironmentTarget:
    # Generated test material only; no operator keys or connections are used.
    public_key = (
        Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    )
    identity = tmp_path / "selected-key"
    identity.write_text("synthetic monitoring key\n")
    return EnvironmentTarget(
        name="production",
        enabled=True,
        ssh_host_alias="monitor-target",
        ssh_isolated=True,
        ssh_hostname="monitor.example.invalid",
        ssh_user="monitor",
        ssh_port=2222,
        ssh_identity_file=str(identity),
        ssh_host_public_key=public_key.decode("ascii"),
    )


def test_collector_uses_only_selected_identity_and_temporary_public_pin(target, tmp_path):
    sibling = tmp_path / "unrelated-key"
    sibling.write_text("unrelated test material\n")
    # This legacy file must be ignored in isolated mode.
    personal_hosts = tmp_path / "personal-known-hosts"
    personal_hosts.write_text("unrelated personal entries\n")
    target = replace(target, ssh_known_hosts_file=str(personal_hosts))
    trust_files = []

    def runner(argv, timeout, max_bytes):
        assert argv[argv.index("-F") + 1] == "/dev/null"
        assert argv[argv.index("-i") + 1] == target.ssh_identity_file
        for option in (
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "ForwardAgent=no",
            "ForwardX11=no",
            "ClearAllForwardings=yes",
            "ControlPath=none",
            "HostName=monitor.example.invalid",
            "User=monitor",
            "Port=2222",
        ):
            assert option in argv
        trust = Path(next(arg.split("=", 1)[1] for arg in argv if arg.startswith("UserKnownHostsFile=")))
        assert trust != personal_hosts
        assert trust.read_text() == f"monitor-target {target.ssh_host_public_key}\n"
        assert list(trust.parent.iterdir()) == [trust]
        assert trust.parent.stat().st_mode & 0o777 == 0o700
        assert str(sibling) not in argv
        trust_files.append(trust)
        return {"exit_code": 0, "stdout": "1"}

    collector = SSHCollector(runner=runner)
    assert collector.run_template(target, "clock_check").exit_code == 0
    assert all(not path.exists() for path in trust_files)
    assert personal_hosts.read_text() == "unrelated personal entries\n"
    assert sibling.read_text() == "unrelated test material\n"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("ssh_hostname", ""),
        ("ssh_hostname", "bad host"),
        ("ssh_user", ""),
        ("ssh_user", "-unsafe"),
        ("ssh_port", 65536),
        ("ssh_identity_file", ""),
        ("ssh_host_public_key", ""),
        ("ssh_host_public_key", "ssh-ed25519 not-a-key"),
        ("ssh_host_public_key", "ssh-ed25519 invalid\ninjected-entry"),
    ],
)
def test_incomplete_isolated_configuration_never_runs_a_command(target, field, value):
    runner = Mock()
    with pytest.raises(UnsafeCommandError):
        SSHCollector(runner=runner).run_template(replace(target, **{field: value}), "clock_check")
    runner.assert_not_called()


def test_public_pin_is_removed_when_execution_fails(target):
    trust_files = []

    def runner(argv, *_):
        trust_files.append(
            Path(next(arg.split("=", 1)[1] for arg in argv if arg.startswith("UserKnownHostsFile=")))
        )
        raise RuntimeError("synthetic command failure")

    with pytest.raises(RuntimeError):
        SSHCollector(runner=runner).run_template(target, "clock_check")
    assert trust_files and all(not path.exists() for path in trust_files)


def test_container_configuration_requires_explicit_connection_and_fixed_identity(tmp_path, target):
    cert = tmp_path / "cert.crt"
    cert.touch()
    settings = load_settings(
        {
            "ADMIN_PASSWORD_HASH": "scrypt$test-only",
            "SESSION_SECRET": "a" * 64,
            "STATE_DIRECTORY": str(tmp_path / "state"),
            "TLS_CERT_FILE": str(cert),
            "TLS_KEY_FILE": str(cert),
            "STACKWATCH_CONTAINER_SSH": "true",
            "PRODUCTION_ENABLED": "true",
            "PRODUCTION_SSH_HOST_ALIAS": target.ssh_host_alias,
            "PRODUCTION_SSH_IDENTITY_FILE": "/unrelated/operator-key",
        }
    )
    configured = settings.environments["production"]
    assert configured.ssh_isolated is True
    assert configured.ssh_identity_file == CONTAINER_SSH_IDENTITY
    report = validate_settings(settings)
    assert any("PRODUCTION_SSH_HOSTNAME" in error for error in report.errors)
    assert any("PRODUCTION_SSH_HOST_PUBLIC_KEY" in error for error in report.errors)
    assert any("PRODUCTION_SSH_IDENTITY_FILE does not exist" in error for error in report.errors)
    valid = replace(settings, environments={"production": target})
    assert validate_settings(valid).ok
    native = load_settings({"PRODUCTION_SSH_HOSTNAME": target.ssh_hostname})
    assert native.environments["production"].ssh_isolated is True
    assert load_settings({}).environments["production"].ssh_isolated is False


def test_host_side_validation_uses_selected_key_without_container_paths(target, tmp_path):
    cert = tmp_path / "cert.crt"
    cert.touch()
    settings = load_settings(
        {
            "ADMIN_PASSWORD_HASH": "scrypt$test-only",
            "SESSION_SECRET": "a" * 64,
            "STATE_DIRECTORY": str(tmp_path / "state"),
            "TLS_CERT_FILE": str(cert),
            "TLS_KEY_FILE": str(cert),
            "STACKWATCH_SSH_KEY_FILE": target.ssh_identity_file,
            "PRODUCTION_ENABLED": "true",
            "PRODUCTION_SSH_HOST_ALIAS": target.ssh_host_alias,
            "PRODUCTION_SSH_HOSTNAME": target.ssh_hostname,
            "PRODUCTION_SSH_USER": target.ssh_user,
            "PRODUCTION_SSH_HOST_PUBLIC_KEY": target.ssh_host_public_key,
        }
    )
    assert settings.environments["production"].ssh_identity_file == target.ssh_identity_file
    assert validate_settings(settings).ok


def test_openssh_resolves_only_explicit_identity_without_connecting(target, tmp_path):
    ssh = shutil.which("ssh")
    if ssh is None:
        pytest.skip("OpenSSH client unavailable")
    trust = tmp_path / "public-pin"
    trust.write_text(f"{target.ssh_host_alias} {target.ssh_host_public_key}\n")
    argv = build_ssh_argv(replace(target, ssh_known_hosts_file=str(trust)), "date -u +%s", 10)
    # -G only evaluates configuration; it never connects to the destination.
    result = subprocess.run([ssh, "-G", *argv[1:]], capture_output=True, text=True, timeout=5, check=True)
    options = result.stdout.splitlines()
    assert [line for line in options if line.startswith("identityfile ")] == [
        f"identityfile {target.ssh_identity_file}"
    ]
    assert "identityagent none" in options
    assert "hostname monitor.example.invalid" in options
    assert "user monitor" in options
    assert "port 2222" in options
    assert "stricthostkeychecking true" in options or "stricthostkeychecking yes" in options
    assert "forwardagent no" in options


def stage_key(source: Path, destination: Path, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    script = (ROOT / "deploy/docker-entrypoint.sh").read_text()
    function = script[script.index("stage_ssh() {") : script.index("\nstage_secret_dir() {")]
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir(exist_ok=True)
    chown = fake_bin / "chown"
    chown.write_text("#!/bin/sh\nexit 0\n")
    chown.chmod(0o755)
    return subprocess.run(
        [
            "bash",
            "-c",
            "set -euo pipefail\n" + function + '\nstage_ssh "$1" "$2"',
            "stage",
            str(source),
            str(destination),
        ],
        env={**os.environ, "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}", "APP_USER": str(os.getuid())},
        capture_output=True,
        text=True,
        timeout=5,
    )


def test_entrypoint_copies_one_file_without_siblings_or_changing_source(tmp_path):
    source_dir = tmp_path / "operator-ssh"
    source_dir.mkdir()
    selected = source_dir / "selected-key"
    selected.write_text("synthetic selected key\n")
    selected.chmod(0o400)
    (source_dir / "unrelated-key").write_text("synthetic unrelated key\n")
    (source_dir / "config").write_text("personal configuration\n")
    destination = tmp_path / "container-ssh"
    result = stage_key(selected, destination, tmp_path)
    assert result.returncode == 0, result.stderr
    assert {path.name for path in destination.iterdir()} == {"monitor_key"}
    assert (destination / "monitor_key").read_text() == selected.read_text()
    assert (destination / "monitor_key").stat().st_mode & 0o777 == 0o600
    assert destination.stat().st_mode & 0o777 == 0o700
    assert selected.stat().st_mode & 0o777 == 0o400


@pytest.mark.parametrize("kind", ["directory", "symlink", "empty"])
def test_entrypoint_rejects_non_key_mounts(tmp_path, kind):
    source = tmp_path / "bad-source"
    if kind == "directory":
        source.mkdir()
        (source / "unrelated-key").write_text("unrelated test content")
    elif kind == "symlink":
        other = tmp_path / "other"
        other.write_text("synthetic key")
        source.symlink_to(other)
    else:
        source.touch()
    destination = tmp_path / "container-ssh"
    result = stage_key(source, destination, tmp_path)
    assert result.returncode != 0
    assert "one nonempty regular file" in result.stderr
    assert list(destination.iterdir()) == []


def test_no_key_mode_exposes_no_credential_and_removes_stale_selected_copy(tmp_path):
    destination = tmp_path / "container-ssh"
    destination.mkdir()
    (destination / "monitor_key").write_text("stale synthetic key")
    result = stage_key(Path("/dev/null"), destination, tmp_path)
    assert result.returncode == 0, result.stderr
    assert list(destination.iterdir()) == []


@pytest.mark.parametrize("kind", ["missing", "directory", "symlink", "empty", "legacy"])
def test_launcher_rejects_unsafe_sources_before_starting_services(tmp_path, kind):
    config = tmp_path / "test.env"
    config.write_text("# No live targets or credentials\n")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "service-invoked"
    for name in ("docker", "colima"):
        tool = fake_bin / name
        tool.write_text('#!/bin/sh\ntouch "$TEST_SERVICE_MARKER"\nexit 1\n')
        tool.chmod(0o755)
    source = tmp_path / "selected"
    if kind == "directory":
        source.mkdir()
    elif kind == "symlink":
        other = tmp_path / "other"
        other.write_text("synthetic key")
        source.symlink_to(other)
    elif kind == "empty":
        source.touch()
    env = {
        "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
        "HOME": str(tmp_path),
        "STACKWATCH_ENV_FILE": str(config),
        "STACKWATCH_SSH_KEY_FILE": str(source),
        "TEST_SERVICE_MARKER": str(marker),
    }
    if kind == "legacy":
        env["STACKWATCH_SSH_DIR"] = str(tmp_path / "personal-ssh")
    result = subprocess.run(
        ["bash", str(ROOT / "scripts/colima_env.sh"), "up"],
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode != 0
    assert "STACKWATCH_SSH" in result.stderr
    assert not marker.exists()


@pytest.mark.parametrize("selected", [False, True])
def test_compose_renders_only_one_read_only_ssh_file_without_contacting_docker(tmp_path, selected):
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("Docker Compose unavailable")
    key = tmp_path / "selected"
    key.write_text("synthetic key")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path)}
    if selected:
        env["STACKWATCH_SSH_KEY_FILE"] = str(key)
    result = subprocess.run(
        [
            docker,
            "--context",
            "default",
            "compose",
            "--env-file",
            "/dev/null",
            "-f",
            str(ROOT / "docker-compose.yml"),
            "config",
            "--format",
            "json",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    service = json.loads(result.stdout)["services"]["stackwatch"]
    ssh_mounts = [mount for mount in service["volumes"] if mount["target"].startswith("/run/stackwatch-ssh")]
    assert len(ssh_mounts) == 1
    mount = ssh_mounts[0]
    assert mount["source"] == (str(key) if selected else "/dev/null")
    assert mount["target"] == "/run/stackwatch-ssh-key"
    assert mount["read_only"] is True
    # Compose omits false booleans from its normalized JSON representation.
    assert mount["bind"].get("create_host_path", False) is False
    assert service["environment"]["STACKWATCH_CONTAINER_SSH"] == "true"
