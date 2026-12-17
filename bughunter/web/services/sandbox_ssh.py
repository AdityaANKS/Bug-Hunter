"""SSH client wrapper for sandbox command execution.

Provides single-shot SSH command execution and readiness checks
using paramiko, isolated from the Docker lifecycle management.
"""

from __future__ import annotations

import contextlib
import threading
import time
from dataclasses import dataclass
from typing import Any


@dataclass
class CommandResult:
    """Result of a command executed via SSH."""

    stdout: str = ""
    stderr: str = ""
    exit_code: int = -1
    duration_ms: int = 0
    truncated: bool = False


# Maximum output size before truncation (256 KB).
_MAX_OUTPUT_BYTES = 256 * 1024


def _read_bounded_stream(stream: Any, max_bytes: int, result_box: dict[str, Any]) -> None:
    """Read a stream up to max_bytes while draining any excess to avoid pipe deadlock."""
    chunks: list[bytes] = []
    total = 0
    truncated = False
    try:
        while True:
            chunk = stream.read(max_bytes)
            if not chunk:
                break
            if total < max_bytes:
                take = min(len(chunk), max_bytes - total)
                chunks.append(chunk[:take])
                total += take
                if take < len(chunk):
                    truncated = True
            else:
                truncated = True
            if len(chunk) < max_bytes:
                break
    except Exception:
        pass
    result_box["data"] = b"".join(chunks)
    result_box["truncated"] = truncated


def ssh_exec(
    host: str,
    port: int,
    user: str,
    password: str,
    command: str,
    timeout: int = 30,
) -> CommandResult:
    """Execute a single command over SSH and return the result.

    Parameters
    ----------
    host:
        SSH host address.
    port:
        SSH port.
    user:
        SSH username.
    password:
        SSH password.
    command:
        Shell command to execute.
    timeout:
        Maximum seconds to wait for the command to finish.

    Returns
    -------
    CommandResult with stdout, stderr, exit_code, and duration.
    """
    import paramiko

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    start = time.monotonic()
    try:
        client.connect(
            hostname=host,
            port=port,
            username=user,
            password=password,
            timeout=min(timeout, 10),
            look_for_keys=False,
            allow_agent=False,
        )

        _stdin, _stdout, _stderr = client.exec_command(command, timeout=timeout)
        with contextlib.suppress(Exception):
            _stdin.close()

        out_box: dict[str, Any] = {"data": b"", "truncated": False}
        err_box: dict[str, Any] = {"data": b"", "truncated": False}
        t_out = threading.Thread(
            target=_read_bounded_stream, args=(_stdout, _MAX_OUTPUT_BYTES, out_box), daemon=True
        )
        t_err = threading.Thread(
            target=_read_bounded_stream, args=(_stderr, _MAX_OUTPUT_BYTES, err_box), daemon=True
        )
        t_out.start()
        t_err.start()
        t_out.join(timeout=timeout + 2)
        t_err.join(timeout=timeout + 2)

        raw_out: bytes = out_box["data"]
        raw_err: bytes = err_box["data"]
        exit_code = _stdout.channel.recv_exit_status()

        elapsed = int((time.monotonic() - start) * 1000)

        truncated = bool(
            out_box["truncated"]
            or err_box["truncated"]
            or len(raw_out) >= _MAX_OUTPUT_BYTES
            or len(raw_err) >= _MAX_OUTPUT_BYTES
        )

        return CommandResult(
            stdout=raw_out.decode("utf-8", errors="replace"),
            stderr=raw_err.decode("utf-8", errors="replace"),
            exit_code=exit_code,
            duration_ms=elapsed,
            truncated=truncated,
        )
    except paramiko.AuthenticationException:
        elapsed = int((time.monotonic() - start) * 1000)
        return CommandResult(
            stderr="SSH authentication failed",
            exit_code=-1,
            duration_ms=elapsed,
        )
    except Exception as exc:
        elapsed = int((time.monotonic() - start) * 1000)
        return CommandResult(
            stderr=f"SSH error: {exc}",
            exit_code=-1,
            duration_ms=elapsed,
        )
    finally:
        client.close()


def ssh_check_ready(
    host: str,
    port: int,
    user: str,
    password: str,
    retries: int = 15,
    delay: float = 1.0,
) -> bool:
    """Poll until SSH is accepting connections.

    Returns True if a connection succeeds within the retry window.
    """
    import paramiko

    for attempt in range(retries):
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host,
                port=port,
                username=user,
                password=password,
                timeout=3,
                look_for_keys=False,
                allow_agent=False,
            )
            return True
        except Exception:
            if attempt < retries - 1:
                time.sleep(delay)
        finally:
            client.close()
    return False
