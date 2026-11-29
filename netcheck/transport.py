"""Talk to devices: SSH via Netmiko, in parallel, with timeouts and a start-rate limit.

Design rules (fleet execution at scale):
  * One device failing never stops the others (partial failure is normal).
  * Every device gets a timeout, so one hung box can't hang the run.
  * Concurrency is capped (max_workers) and session starts are rate-limited,
    so we don't hammer device CPUs or the AAA server.
  * Credentials come from the environment (.env), never from code or intent.

Pieces:
  * Result            - what happened on one device.
  * Transport         - the interface: "run these commands on this device".
  * NetmikoTransport  - the real SSH implementation of Transport.
                        Tests swap in a fake one, so they need no lab.
  * load_dotenv / credentials - get the username and password.
  * run_parallel      - fan a Transport out across many devices.
"""
from __future__ import annotations

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from .inventory import Device, Intent


class CredentialError(Exception):
    """Username or password environment variable is missing or empty."""
    pass


@dataclass
class Result:
    """Outcome for one device. ok=False means `error` says why and `outputs` is empty."""
    device: str
    ok: bool
    outputs: dict[str, str] = field(default_factory=dict)   # command -> output
    error: str | None = None
    elapsed: float = 0.0                                     # seconds spent on this device


class Transport(Protocol):
    """Anything with this run() method can be used, real SSH or a test fake."""
    def run(self, device: Device, commands: list[str]) -> dict[str, str]: ...


# ---------------------------------------------------------------------------
# Credentials
# ---------------------------------------------------------------------------

def load_dotenv(path: str | Path = ".env") -> None:
    """Tiny .env loader (KEY=VALUE lines). Existing environment variables win."""
    p = Path(path)
    if not p.exists():
        return                      # no .env is fine; the variables may already be set
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:   # skip blanks, comments, junk
            continue
        key, _, value = line.partition("=")
        # setdefault = only set if not already in the environment; surrounding quotes are dropped.
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def credentials(intent: Intent) -> tuple[str, str]:
    """Return (username, password) from the env vars named in inventory.yaml `credentials_env`."""
    # inventory.yaml names the variables; the values themselves live only in the environment.
    user_var = intent.credentials_env.get("username", "NETCHECK_USER")
    pass_var = intent.credentials_env.get("password", "NETCHECK_PASS")
    user, password = os.environ.get(user_var), os.environ.get(pass_var)
    if not user or not password:
        raise CredentialError(f"set {user_var} and {pass_var} in your environment or .env")
    return user, password


# ---------------------------------------------------------------------------
# Real SSH
# ---------------------------------------------------------------------------

class NetmikoTransport:
    """Real SSH. Imported lazily so tests and --dry-run work without netmiko installed."""

    def __init__(self, platform: str, username: str, password: str, timeout: int = 20):
        # timeout (seconds) is used for connecting, logging in, the banner, and each command.
        self.platform, self.username, self.password, self.timeout = platform, username, password, timeout

    def run(self, device: Device, commands: list[str]) -> dict[str, str]:
        """Open one SSH session, run each command in order, close. Raises on any failure."""
        from netmiko import ConnectHandler  # noqa: WPS433 (lazy import is deliberate)

        params = dict(
            device_type=self.platform,
            host=device.mgmt_ip,
            username=self.username,
            password=self.password,
            secret=self.password,    # enable secret: assumed to be the same as the login password
            conn_timeout=self.timeout,
            auth_timeout=self.timeout,
            banner_timeout=self.timeout,
            fast_cli=False,          # IOU/IOS 15 in a VM is slow; don't race it
        )
        outputs: dict[str, str] = {}
        with ConnectHandler(**params) as conn:      # "with" guarantees the session is closed
            for cmd in commands:
                outputs[cmd] = conn.send_command(cmd, read_timeout=self.timeout)
        return outputs


# ---------------------------------------------------------------------------
# Fleet fan-out
# ---------------------------------------------------------------------------

def run_parallel(
    devices: list[Device],
    commands: list[str],
    transport: Transport,
    max_workers: int = 5,              # max sessions open at the same time
    starts_per_second: float = 5.0,    # max new sessions started per second (0 = no limit)
) -> list[Result]:
    """Run commands on every device concurrently. Returns one Result per device, in input order."""
    # Rate limiter: every session start must be at least min_gap seconds after the
    # previous one. The lock makes threads take turns at checking and updating
    # last_start (a one-item list so worker() can modify it).
    min_gap = 1.0 / starts_per_second if starts_per_second > 0 else 0.0
    gate = threading.Lock()
    last_start = [0.0]

    def worker(dev: Device) -> Result:
        """Runs in a pool thread: wait for a start slot, run, and always return a Result."""
        with gate:  # rate-limit session *starts*, not whole sessions
            wait = last_start[0] + min_gap - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            last_start[0] = time.monotonic()
        t0 = time.monotonic()
        try:
            out = transport.run(dev, commands)
            return Result(dev.name, True, out, elapsed=time.monotonic() - t0)
        except Exception as exc:  # partial failure: record it and carry on
            return Result(dev.name, False, error=f"{type(exc).__name__}: {exc}", elapsed=time.monotonic() - t0)

    # Submit every device; collect results as each one finishes (fastest first)...
    results: dict[str, Result] = {}
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        futures = {pool.submit(worker, d): d.name for d in devices}
        for fut in as_completed(futures):
            r = fut.result()
            results[r.device] = r
    # ...then return them in the original order, so output is predictable.
    return [results[d.name] for d in devices]
