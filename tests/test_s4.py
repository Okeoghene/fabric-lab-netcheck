"""S4 tests: run with the lab powered off (no SSH, no netmiko needed)."""
import copy
import time

import pytest
import yaml

from netcheck.inventory import IntentError, load_intent
from netcheck.run import EXIT_FAILURES, EXIT_OK, EXIT_REFUSED, execute
from netcheck.transport import run_parallel


@pytest.fixture
def intent():
    return load_intent("tests/intent")


class FakeTransport:
    """Pretends to be SSH: each device takes `delay` seconds; listed devices fail."""

    def __init__(self, delay=0.2, fail=()):
        self.delay, self.fail = delay, set(fail)

    def run(self, device, commands):
        time.sleep(self.delay)
        if device.name in self.fail:
            raise TimeoutError("no response")
        return {c: f"{device.name}: output of {c}" for c in commands}


# ---------- intent ----------
def test_intent_loads(intent):
    assert len(intent.devices) == 5
    assert len(intent.links) == 6
    assert intent.expected["ecmp_paths"] == 2


def test_cabling_rule_holds(intent):
    # spine S Ethernet0/L <-> leaf L Ethernet0/S
    for link in intent.links:
        s, l = int(link.a.device[-1]), int(link.z.device[-1])
        assert link.a.interface == f"Ethernet0/{l}"
        assert link.z.interface == f"Ethernet0/{s}"


def test_bad_intent_is_rejected(tmp_path):
    inv = yaml.safe_load(open("tests/intent/inventory.yaml"))
    cab = yaml.safe_load(open("tests/intent/cabling.yaml"))
    bad = copy.deepcopy(cab)
    bad["links"][0]["z"]["ip"] = "10.9.9.9"            # outside its /31
    bad["links"][1]["a"]["interface"] = "Ethernet0/1"  # port already used by L1
    (tmp_path / "inventory.yaml").write_text(yaml.safe_dump(inv))
    (tmp_path / "cabling.yaml").write_text(yaml.safe_dump(bad))
    with pytest.raises(IntentError) as err:
        load_intent(tmp_path)
    assert "not in 10.1.1.0/31" in str(err.value)
    assert "used by more than one link" in str(err.value)


def test_select(intent):
    assert [d.name for d in intent.select(role="spine")] == ["spine1", "spine2"]
    with pytest.raises(IntentError):
        intent.select(["leaf9"])


# ---------- transport ----------
def test_parallel_is_faster_than_serial(intent):
    devices = intent.select()
    t0 = time.monotonic()
    results = run_parallel(devices, ["show clock"], FakeTransport(delay=0.5), max_workers=5, starts_per_second=50)
    assert time.monotonic() - t0 < 1.5          # serial would be 2.5 s
    assert all(r.ok for r in results)


def test_one_failure_does_not_stop_the_rest(intent):
    results = run_parallel(intent.select(), ["show clock"], FakeTransport(delay=0.05, fail=["leaf2"]))
    by = {r.device: r for r in results}
    assert not by["leaf2"].ok and "TimeoutError" in by["leaf2"].error
    assert sum(r.ok for r in results) == 4


# ---------- run safety ----------
def test_dry_run_touches_nothing(intent):
    lines = []
    assert execute(intent.select(), "show clock", None, dry_run=True, out=lines.append) == EXIT_OK
    assert "would run" in lines[0]


def test_blast_radius_cap(intent):
    lines = []
    code = execute(intent.select(), "show clock", FakeTransport(), max_devices=2, out=lines.append)
    assert code == EXIT_REFUSED and "5 devices targeted" in lines[0]


def test_config_commands_refused(intent):
    lines = []
    code = execute(intent.select(), "reload", FakeTransport(), out=lines.append)
    assert code == EXIT_REFUSED and "not read-only" in lines[0]


def test_failures_set_exit_code_and_save(intent, tmp_path):
    code = execute(intent.select(), "show ip bgp summary", FakeTransport(delay=0.01, fail=["spine2"]),
                   save_dir=str(tmp_path), out=lambda *_: None)
    assert code == EXIT_FAILURES
    assert (tmp_path / "leaf1" / "show_ip_bgp_summary.txt").exists()
    assert not (tmp_path / "spine2").exists()
