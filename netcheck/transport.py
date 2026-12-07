"""Talk to devices: SSH via Netmiko, in parallel, with timeouts and a start-rate limit.

Design rules (fleet execution at scale):
  * One device failing never stops the others (partial failure is normal).
  * Every device gets a timeout, so one hung box can't hang the run.
  * Concurrency is capped (max_workers) and session starts are rate-limited,
    so we don't hammer device CPUs or the AAA server.
  * Credentials come from the environment (.env), never from code or intent.
"""
from __future__ import annotations

import logging
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Protocol, Union

from .inventory import Device, Intent

logging.getLogger("paramiko").setLevel(logging.CRITICAL)  # errors are reported per device in Result


class CredentialError(Exception):
    pass


@dataclass
class Result:
    device: str
    ok: bool
    outputs: dict[str, str] = field(default_factory=dict)   # command -> output
    error: str | None = None
    elapsed: float = 0.0


class ConfigError(Exception):
    """The device rejected a config line (e.g. '% Invalid input')."""


class Transport(Protocol):
    def run(self, device: Device, commands: list[str]) -> dict[str, str]: ...


class ConfigTransport(Transport, Protocol):
    """Read AND write. Only `repair` gets one of these; `run`/`validate`/`links` stay read-only."""

    def configure(self, device: Device, lines: list[str]) -> str: ...


_REJECTED = re.compile(r"^% (Invalid|Incomplete|Ambiguous)", re.M)


def load_dotenv(path: str | Path = ".env") -> None:
    """Tiny .env loader (KEY=VALUE lines). Existing environment variables win."""
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def credentials(intent: Intent) -> tuple[str, str]:
    user_var = intent.credentials_env.get("username", "NETCHECK_USER")
    pass_var = intent.credentials_env.get("password", "NETCHECK_PASS")
    user, password = os.environ.get(user_var), os.environ.get(pass_var)
    if not user or not password:
        raise CredentialError(f"set {user_var} and {pass_var} in your environment or .env")
    return user, password


class NetmikoTransport:
    """Real SSH. Imported lazily so tests and --dry-run work without netmiko installed."""

    def __init__(self, platform: str, username: str, password: str, timeout: int = 20):
        self.platform, self.username, self.password, self.timeout = platform, username, password, timeout

    def run(self, device: Device, commands: list[str]) -> dict[str, str]:
        from netmiko import ConnectHandler  # noqa: WPS433 (lazy import is deliberate)

        params = dict(
            device_type=self.platform,
            host=device.mgmt_ip,
            username=self.username,
            password=self.password,
            secret=self.password,
            conn_timeout=self.timeout,
            auth_timeout=self.timeout,
            banner_timeout=self.timeout,
            fast_cli=False,          # IOU/IOS 15 in a VM is slow; don't race it
        )
        outputs: dict[str, str] = {}
        with ConnectHandler(**params) as conn:
            for cmd in commands:
                outputs[cmd] = conn.send_command(cmd, read_timeout=self.timeout)
        return outputs

    def configure(self, device: Device, lines: list[str]) -> str:
        """Push config lines (running-config only; nothing is saved to startup).
        Raises ConfigError if IOS rejects any line, so a half-applied change is never silent."""
        from netmiko import ConnectHandler

        params = dict(device_type=self.platform, host=device.mgmt_ip, username=self.username,
                      password=self.password, secret=self.password, conn_timeout=self.timeout,
                      auth_timeout=self.timeout, banner_timeout=self.timeout, fast_cli=False)
        with ConnectHandler(**params) as conn:
            conn.enable()
            output = conn.send_config_set(lines, read_timeout=self.timeout)
        if _REJECTED.search(output):
            raise ConfigError(f"{device.name} rejected config:\n{output}")
        return output


def run_parallel(
    devices: list[Device],
    commands: Union[list[str], Callable[[Device], list[str]]],
    transport: Transport,
    max_workers: int = 5,
    starts_per_second: float = 5.0,
) -> list[Result]:
    """Run commands on every device concurrently. Returns one Result per device, in input order."""
    min_gap = 1.0 / starts_per_second if starts_per_second > 0 else 0.0
    gate = threading.Lock()
    last_start = [0.0]

    def worker(dev: Device) -> Result:
        with gate:  # rate-limit session *starts*, not whole sessions
            wait = last_start[0] + min_gap - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            last_start[0] = time.monotonic()
        t0 = time.monotonic()
        try:
            cmds = commands(dev) if callable(commands) else commands
            out = transport.run(dev, cmds)
            return Result(dev.name, True, out, elapsed=time.monotonic() - t0)
        except Exception as exc:  # partial failure: record it and carry on
            return Result(dev.name, False, error=f"{type(exc).__name__}: {exc}", elapsed=time.monotonic() - t0)

    results: dict[str, Result] = {}
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        futures = {pool.submit(worker, d): d.name for d in devices}
        for fut in as_completed(futures):
            r = fut.result()
            results[r.device] = r
    return [results[d.name] for d in devices]
