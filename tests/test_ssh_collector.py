from __future__ import annotations

import os
import sys
import time
import tracemalloc
from collections.abc import Callable

from src.collectors.ssh import MAX_STDERR_BYTES, SSHCollector


def _measure_peak_bytes[T](fn: Callable[[], T]) -> tuple[T, int]:
    was_tracing = tracemalloc.is_tracing()
    if not was_tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        result = fn()
        _, peak = tracemalloc.get_traced_memory()
        return result, peak
    finally:
        if not was_tracing:
            tracemalloc.stop()


def _is_pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def test_stdout_receive_memory_is_bounded_when_output_exceeds_limit() -> None:
    ssh = SSHCollector(timeout_seconds=10, max_output_bytes=1024)
    script = (
        "import sys; "
        "chunk = b'A' * 65536; "
        "[(sys.stdout.buffer.write(chunk), sys.stdout.buffer.flush()) for _ in range(128)]"
    )

    (code, out, err, timed_out, truncated), peak_bytes = _measure_peak_bytes(
        lambda: ssh._exec_subprocess([sys.executable, "-c", script])
    )

    assert code == 0
    assert timed_out is False
    assert truncated is True
    assert out == "A" * 1024
    assert err == ""
    # Child emitted 8 MiB; receive-time memory must stay well below 1 MiB.
    assert peak_bytes < 512 * 1024


def test_stderr_receive_memory_is_bounded_when_output_exceeds_limit() -> None:
    ssh = SSHCollector(timeout_seconds=10, max_output_bytes=4096)
    script = (
        "import sys; "
        "sys.stdout.buffer.write(b'ok\\n'); sys.stdout.buffer.flush(); "
        "chunk = b'E' * 65536; "
        "[(sys.stderr.buffer.write(chunk), sys.stderr.buffer.flush()) for _ in range(128)]"
    )

    (code, out, err, timed_out, truncated), peak_bytes = _measure_peak_bytes(
        lambda: ssh._exec_subprocess([sys.executable, "-c", script], merge_stderr=False)
    )

    assert code == 0
    assert timed_out is False
    assert truncated is True
    assert out == "ok\n"
    assert len(err.encode("utf-8")) == MAX_STDERR_BYTES
    assert err == "E" * MAX_STDERR_BYTES
    # Child emitted 8 MiB on stderr; receive-time memory must stay well below 1 MiB.
    assert peak_bytes < 512 * 1024


def test_exact_output_limit_does_not_mark_truncated() -> None:
    ssh = SSHCollector(timeout_seconds=5, max_output_bytes=64)

    code_exact, out_exact, _, timed_out_exact, truncated_exact = ssh._exec_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 64)"]
    )
    assert code_exact == 0
    assert timed_out_exact is False
    assert truncated_exact is False
    assert out_exact == "x" * 64

    code_over, out_over, _, timed_out_over, truncated_over = ssh._exec_subprocess(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 65)"]
    )
    assert code_over == 0
    assert timed_out_over is False
    assert truncated_over is True
    assert out_over == "x" * 64


def test_timeout_and_process_group_cleanup_after_output_limit_reached() -> None:
    ssh = SSHCollector(timeout_seconds=1, max_output_bytes=128)
    script = (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        "sys.stdout.write(f'{child.pid}\\n')\n"
        "sys.stdout.flush()\n"
        "chunk = b'Z' * 16384\n"
        "while True:\n"
        "    sys.stdout.buffer.write(chunk)\n"
        "    sys.stdout.buffer.flush()\n"
        "    time.sleep(0.01)\n"
    )

    code, out, _, timed_out, truncated = ssh._exec_subprocess([sys.executable, "-c", script])

    assert timed_out is True
    assert truncated is True
    assert code == -1
    assert len(out.encode("utf-8")) <= 128

    first_line = out.splitlines()[0].strip()
    grandchild_pid = int(first_line)
    deadline = time.monotonic() + 2.0
    while _is_pid_alive(grandchild_pid) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _is_pid_alive(grandchild_pid)


def test_timeout_when_process_hangs_after_closing_pipes_past_limit() -> None:
    ssh = SSHCollector(timeout_seconds=1, max_output_bytes=64)
    script = (
        "import sys, time; "
        "sys.stdout.buffer.write(b'B' * 4096); "
        "sys.stdout.buffer.flush(); "
        "sys.stdout.close(); "
        "sys.stderr.close(); "
        "time.sleep(30)"
    )

    code, out, _, timed_out, truncated = ssh._exec_subprocess([sys.executable, "-c", script])

    assert timed_out is True
    assert truncated is True
    assert code == -1
    assert out == "B" * 64
