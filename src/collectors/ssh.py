from __future__ import annotations

import contextlib
import os
import re
import selectors
import shlex
import signal
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import IO

from config.settings import (
    SAFE_ALIAS_RE,
    SAFE_PATH_RE,
    SAFE_SERVICE_RE,
    EnvironmentTarget,
    isolated_ssh_errors,
)
from src.core.redactor import to_utc_iso, utc_now

MAX_STDERR_BYTES = 32768
READ_CHUNK_BYTES = 8192


class UnsafeCommandError(ValueError):
    pass


@dataclass(frozen=True)
class SSHCommandResult:
    environment: str
    template_name: str
    command_args: tuple[str, ...]
    exit_code: int
    stdout: str
    stderr: str
    truncated: bool
    timed_out: bool
    started_at: str
    finished_at: str
    duration_ms: int
    clock_skew_seconds: float | None = None


def validate_environment_for_ssh(environment: EnvironmentTarget) -> None:
    if not environment.ssh_host_alias or not SAFE_ALIAS_RE.match(environment.ssh_host_alias):
        raise UnsafeCommandError(f"Invalid SSH host alias for {environment.name!r}")
    if environment.compose_directory and not SAFE_PATH_RE.match(environment.compose_directory):
        raise UnsafeCommandError(f"Invalid compose directory for {environment.name!r}")
    if environment.compose_project and not SAFE_ALIAS_RE.match(environment.compose_project):
        raise UnsafeCommandError(f"Invalid compose project for {environment.name!r}")
    if environment.event_journal_path and (
        not SAFE_PATH_RE.fullmatch(environment.event_journal_path)
        or not SAFE_PATH_RE.fullmatch(environment.event_journal_reader)
    ):
        raise UnsafeCommandError("Event journal paths must be absolute safe paths")
    for service in environment.services:
        if not SAFE_SERVICE_RE.match(service):
            raise UnsafeCommandError(f"Invalid service name: {service!r}")


def _compose_prefix(environment: EnvironmentTarget) -> str:
    parts = ["docker", "compose"]
    if environment.compose_directory:
        parts.extend(["--project-directory", shlex.quote(environment.compose_directory)])
    if environment.compose_project:
        parts.extend(["-p", shlex.quote(environment.compose_project)])
    for compose_file in environment.compose_files:
        parts.extend(["-f", shlex.quote(compose_file)])
    return " ".join(parts)


def build_remote_command(
    environment: EnvironmentTarget,
    template_name: str,
    *,
    service: str | None = None,
    since_iso: str | None = None,
    until_iso: str | None = None,
    journal_cursor: str = "",
    max_bytes: int = 262144,
    tail_lines: int = 200,
) -> str:
    validate_environment_for_ssh(environment)

    if service is not None:
        if not SAFE_SERVICE_RE.match(service):
            raise UnsafeCommandError(f"Unsafe service name: {service!r}")
        if environment.services and service not in environment.services:
            raise UnsafeCommandError(
                f"Service {service!r} is not in configured services for {environment.name!r}"
            )

    tail_bounded = max(1, min(int(tail_lines), 1000))

    if template_name == "clock_check":
        return "date -u +%s"
    if template_name == "event_journal":
        if not environment.event_journal_path or not environment.compose_project:
            raise UnsafeCommandError("Event journal path and Compose project are required")
        if journal_cursor and not re.fullmatch(r"[a-f0-9]{32}:[0-9]{1,20}", journal_cursor):
            raise UnsafeCommandError("Invalid event journal cursor")
        if not 1024 <= max_bytes <= 1048576:
            raise UnsafeCommandError("Invalid event journal output cap")
        return shlex.join(
            [
                "python3",
                environment.event_journal_reader,
                "read",
                "--path",
                environment.event_journal_path,
                "--project",
                environment.compose_project,
                "--after",
                journal_cursor,
                "--max-bytes",
                str(max_bytes),
            ]
        )
    if template_name == "compose_ps":
        return f"{_compose_prefix(environment)} ps --all --format json"
    if template_name == "compose_logs":
        if not service:
            raise UnsafeCommandError("compose_logs requires a configured service name.")
        since_part = f" --since {shlex.quote(since_iso)}" if since_iso else ""
        until_part = f" --until {shlex.quote(until_iso)}" if until_iso else ""
        # A line tail would silently discard the beginning of an offline backlog.
        tail = "all" if since_iso and until_iso else str(tail_bounded)
        return (
            f"{_compose_prefix(environment)} logs --no-color --no-log-prefix --timestamps "
            f"--tail {tail}{since_part}{until_part} {shlex.quote(service)}"
        )
    if template_name == "docker_events_snapshot":
        since_argument = shlex.quote(since_iso or "5m")
        filters = " --filter type=container"
        if environment.compose_project:
            filters += " --filter " + shlex.quote(
                f"label=com.docker.compose.project={environment.compose_project}"
            )
        return f"docker events --since {since_argument} --until 0s{filters} --format '{{{{json .}}}}'"
    if template_name == "host_resources":
        return "df -P /; echo '---MEM---'; free -m; echo '---STATS---'; docker stats --no-stream --format '{{json .}}'"
    if template_name == "compose_images":
        return f"{_compose_prefix(environment)} images --format json"
    if template_name == "audit_tail":
        if not environment.audit_source or not SAFE_PATH_RE.match(environment.audit_source):
            raise UnsafeCommandError("No safe audit_source configured for this environment.")
        return f"tail -n {tail_bounded} {shlex.quote(environment.audit_source)}"

    raise UnsafeCommandError(f"Unknown or unapproved command template: {template_name!r}")


def build_local_commands(
    environment: EnvironmentTarget, template_name: str, **kwargs: object
) -> list[list[str]]:
    if environment.name != "local" or environment.transport != "local":
        raise UnsafeCommandError("Local execution requires the explicit local environment.")
    if not SAFE_ALIAS_RE.fullmatch(environment.docker_context) or environment.docker_context.startswith("-"):
        raise UnsafeCommandError("Invalid local Docker context.")
    if not environment.compose_directory or not environment.compose_project:
        raise UnsafeCommandError("Local collection requires an explicit Compose directory and project.")
    validated = replace(environment, ssh_host_alias="localhost")
    command = build_remote_command(validated, template_name, **kwargs)  # type: ignore[arg-type]
    if template_name == "host_resources":
        compose = shlex.split(_compose_prefix(validated))
        commands = [["df", "-P", "/"], ["free", "-m"], [*compose, "stats", "--no-stream", "--format", "json"]]
    else:
        commands = [shlex.split(command)]
    return [
        [argv[0], "--context", environment.docker_context, *argv[1:]] if argv[0] == "docker" else argv
        for argv in commands
    ]


def build_ssh_argv(environment: EnvironmentTarget, remote_command: str, timeout_seconds: int) -> list[str]:
    validate_environment_for_ssh(environment)
    argv = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"ConnectTimeout={max(2, min(timeout_seconds, 30))}",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
    ]
    if environment.ssh_isolated:
        errors = isolated_ssh_errors(environment)
        if errors or not environment.ssh_known_hosts_file:
            raise UnsafeCommandError("Incomplete isolated SSH configuration: " + " ".join(errors))
        argv.extend(["-F", "/dev/null"])
        for option in (
            "IdentityAgent=none",
            "ForwardAgent=no",
            "ForwardX11=no",
            "ClearAllForwardings=yes",
            "RequestTTY=no",
            "ControlMaster=no",
            "ControlPath=none",
            "GlobalKnownHostsFile=/dev/null",
            "PreferredAuthentications=publickey",
            f"HostName={environment.ssh_hostname}",
            f"User={environment.ssh_user}",
            f"Port={environment.ssh_port}",
            f"HostKeyAlias={environment.ssh_host_alias}",
        ):
            argv.extend(["-o", option])
    if environment.ssh_known_hosts_file:
        argv.extend(["-o", f"UserKnownHostsFile={environment.ssh_known_hosts_file}"])
    if environment.ssh_identity_file:
        argv.extend(["-i", environment.ssh_identity_file, "-o", "IdentitiesOnly=yes"])
    argv.extend(["--", environment.ssh_host_alias, remote_command])
    return argv


class SSHCollector:
    def __init__(
        self,
        *,
        timeout_seconds: int = 15,
        max_output_bytes: int = 262144,
        runner: Callable[[list[str], int, int], dict[str, object]] | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self._runner = runner
        self.clock = clock

    def run_template(
        self,
        environment: EnvironmentTarget,
        template_name: str,
        *,
        service: str | None = None,
        since_iso: str | None = None,
        until_iso: str | None = None,
        journal_cursor: str = "",
        tail_lines: int = 200,
    ) -> SSHCommandResult:
        with contextlib.ExitStack() as stack:
            if environment.transport == "ssh" and environment.ssh_isolated:
                errors = isolated_ssh_errors(environment)
                if errors:
                    raise UnsafeCommandError("Incomplete isolated SSH configuration: " + " ".join(errors))
                directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="stackwatch-ssh-"))
                known_hosts = Path(directory) / "known_hosts"
                known_hosts.write_text(
                    f"{environment.ssh_host_alias} {environment.ssh_host_public_key}\n", encoding="ascii"
                )
                environment = replace(environment, ssh_known_hosts_file=str(known_hosts))
            return self._run_template(
                environment,
                template_name,
                service=service,
                since_iso=since_iso,
                until_iso=until_iso,
                journal_cursor=journal_cursor,
                tail_lines=tail_lines,
            )

    def _run_template(
        self,
        environment: EnvironmentTarget,
        template_name: str,
        *,
        service: str | None = None,
        since_iso: str | None = None,
        until_iso: str | None = None,
        journal_cursor: str = "",
        tail_lines: int = 200,
    ) -> SSHCommandResult:
        arguments: dict[str, object] = {
            "service": service,
            "since_iso": since_iso,
            "until_iso": until_iso,
            "journal_cursor": journal_cursor,
            "max_bytes": self.max_output_bytes,
            "tail_lines": tail_lines,
        }
        if environment.transport == "local":
            commands = build_local_commands(environment, template_name, **arguments)
        elif environment.transport == "ssh":
            remote_command = build_remote_command(
                environment,
                template_name,
                service=service,
                since_iso=since_iso,
                until_iso=until_iso,
                journal_cursor=journal_cursor,
                max_bytes=self.max_output_bytes,
                tail_lines=tail_lines,
            )
            commands = [build_ssh_argv(environment, remote_command, self.timeout_seconds)]
        else:
            raise UnsafeCommandError("Unsupported collection transport.")
        argv = commands[0]
        started = self.clock()
        started_monotonic = time.monotonic()

        if self._runner is not None:
            raw = self._runner(argv, self.timeout_seconds, self.max_output_bytes)
            raw_exit = raw.get("exit_code", 1)
            exit_code = int(raw_exit) if isinstance(raw_exit, (int, str)) else 1
            stdout = str(raw.get("stdout", ""))
            stderr = str(raw.get("stderr", ""))
            timed_out = bool(raw.get("timed_out", False))
            truncated = bool(raw.get("truncated", False))
        else:
            results = [
                self._exec_subprocess(command, merge_stderr=template_name == "compose_logs")
                for command in commands
            ]
            exit_code = next((result[0] for result in results if result[0] != 0), 0)
            stdout = "\n".join(result[1] for result in results)
            stderr = "\n".join(result[2] for result in results)
            timed_out = any(result[3] for result in results)
            truncated = any(result[4] for result in results)
            if len(stdout.encode("utf-8")) > self.max_output_bytes:
                stdout = stdout.encode("utf-8")[: self.max_output_bytes].decode("utf-8", errors="replace")
                truncated = True
            if len(stderr.encode("utf-8")) > MAX_STDERR_BYTES:
                stderr = stderr.encode("utf-8")[:MAX_STDERR_BYTES].decode("utf-8", errors="replace")
                truncated = True

        finished = self.clock()
        duration_ms = int((time.monotonic() - started_monotonic) * 1000)

        skew: float | None = None
        if template_name == "clock_check" and exit_code == 0 and stdout.strip().isdigit():
            remote_epoch = int(stdout.strip())
            skew = round(remote_epoch - finished.timestamp(), 2)

        return SSHCommandResult(
            environment=environment.name,
            template_name=template_name,
            command_args=tuple(argv),
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            truncated=truncated,
            timed_out=timed_out,
            started_at=to_utc_iso(started),
            finished_at=to_utc_iso(finished),
            duration_ms=duration_ms,
            clock_skew_seconds=skew,
        )

    def _exec_subprocess(
        self, argv: list[str], *, merge_stderr: bool = False
    ) -> tuple[int, str, str, bool, bool]:
        process = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            shell=False,
            start_new_session=True,
        )
        stdout_limit = max(0, self.max_output_bytes)
        stderr_limit = MAX_STDERR_BYTES
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        timed_out = False
        truncated = False
        deadline = time.monotonic() + max(0.0, float(self.timeout_seconds))

        try:
            with selectors.DefaultSelector() as selector:
                active_streams: dict[int, tuple[IO[bytes], bytearray, int]] = {}
                for stream, buf, limit in (
                    (process.stdout, stdout_buf, stdout_limit),
                    (process.stderr, stderr_buf, stderr_limit),
                ):
                    if stream is not None:
                        fd = stream.fileno()
                        os.set_blocking(fd, False)
                        selector.register(fd, selectors.EVENT_READ)
                        active_streams[fd] = (stream, buf, limit)

                while active_streams:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        break

                    ready = selector.select(timeout=remaining)
                    if not ready:
                        if time.monotonic() >= deadline:
                            timed_out = True
                            break
                        continue

                    for key, _ in ready:
                        fd = key.fd
                        stream, buf, limit = active_streams[fd]
                        try:
                            chunk = os.read(fd, READ_CHUNK_BYTES)
                        except BlockingIOError:
                            continue
                        except OSError:
                            chunk = b""

                        if not chunk:
                            selector.unregister(fd)
                            active_streams.pop(fd, None)
                            with contextlib.suppress(OSError):
                                stream.close()
                            continue

                        space_left = limit - len(buf)
                        if space_left > 0:
                            if len(chunk) > space_left:
                                buf.extend(chunk[:space_left])
                                truncated = True
                            else:
                                buf.extend(chunk)
                        else:
                            truncated = True

            if not timed_out and process.poll() is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                else:
                    try:
                        process.wait(timeout=remaining)
                    except subprocess.TimeoutExpired:
                        timed_out = True

            if timed_out:
                self._close_pipes(process)
                self._terminate_process_group(process)
        except BaseException:
            self._close_pipes(process)
            self._terminate_process_group(process)
            raise
        finally:
            self._close_pipes(process)

        stdout = stdout_buf.decode("utf-8", errors="replace")
        stderr = stderr_buf.decode("utf-8", errors="replace")
        exit_code = -1 if timed_out else (process.returncode if process.returncode is not None else -1)
        return exit_code, stdout, stderr, timed_out, truncated

    @staticmethod
    def _close_pipes(process: subprocess.Popen[bytes]) -> None:
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()

    @staticmethod
    def _terminate_process_group(process: subprocess.Popen[bytes]) -> None:
        try:
            process_group_id = os.getpgid(process.pid)
            os.killpg(process_group_id, signal.SIGTERM)
            try:
                process.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                os.killpg(process_group_id, signal.SIGKILL)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=1.5)
        except ProcessLookupError:
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=1.5)
        except OSError:
            process.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=1.5)
