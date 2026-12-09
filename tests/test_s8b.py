"""S8b tests: the Markdown report (offline)."""
import copy

import pytest

from netcheck.cli import main
from netcheck.inventory import load_intent
from netcheck.links import COMMANDS, assess
from netcheck.report import render
from netcheck.run import fixture_name
from tests.test_s8 import bgp, no_bfd

FX = "tests/fixtures"


@pytest.fixture
def intent():
    return load_intent("tests/intent")


@pytest.fixture
def snap(intent):
    return {d.name: {c: open(f"{FX}/{d.name}/{fixture_name(c)}", encoding="utf-8").read() for c in COMMANDS}
            for d in intent.select()}


def test_healthy_report(intent, snap, tmp_path):
    md = render(intent, assess(intent, snap, {}, interval=0), [], tmp_path, generated="T")
    assert "**HEALTHY**" in md and "## Faults\n\nNone." in md and "No open repairs" in md


def test_power_report_groups_one_fault_with_action(intent, snap, tmp_path):
    s = copy.deepcopy(snap)
    del s["spine2"]
    for leaf, ip in (("leaf1", "10.1.2.0"), ("leaf2", "10.1.2.2"), ("leaf3", "10.1.2.4")):
        no_bfd(s, leaf, ip); bgp(s, leaf, ip, "00:00:30", "Active")
    md = render(intent, assess(intent, s, {}, interval=0), ["spine2"], tmp_path, generated="T")
    assert "### DEVICE-POWER: L4,L5,L6" in md and "Treat as ONE device fault" in md
    assert "Not collected (unreachable on OOB): spine2" in md
    assert "| L4 | down | device-power |" in md


def test_report_lists_open_repair(intent, tmp_path):
    from tests.test_s7 import FakeFabric, fault, make_ctx
    from netcheck.repair.workflow import OK, start
    fab = FakeFabric(intent); fault(fab)
    ctx, _ = make_ctx(intent, fab, tmp_path)
    assert start(ctx, "L5", execute=True) == OK
    ctx.store.db.close()
    (tmp_path / "nc.db").rename(tmp_path / "netcheck.db")   # make_ctx's name -> the real one
    first = {d.name: fab.run(d, COMMANDS) for d in intent.select()}
    md = render(intent, assess(intent, first, {}, interval=0), [], tmp_path, generated="T")
    assert "### MAINTENANCE: L5" in md                     # drained link is planned work, not a new fault
    assert "| L5 | NC-0001 | leaf2 | drained | MOCK-SR-0010 |" in md
    assert "NC-0001" in md.split("## Work in progress")[1]


def test_cli_writes_report(tmp_path):
    out = tmp_path / "r.md"
    rc = main(["--intent", "tests/intent", "links", "--from-fixtures", FX, "--report", str(out),
               "--state-dir", str(tmp_path)])
    assert rc == 0 and out.read_text(encoding="utf-8").startswith("# netcheck report: lab-fabric-01")


def test_validate_no_physical_hint_when_device_not_collected(intent):
    """8 Dec: spine1 unreachable over SSH after the lab rebuild, data plane fine (ECMP + reach passed).
    validate must not blame the physical links just because it couldn't collect from spine1."""
    from netcheck.validate import CMD_BGP, CMD_LLDP, CMD_ROUTE, evaluate
    healthy = {}
    for d in intent.select():
        healthy[d.name] = {c: open(f"{FX}/{d.name}/{fixture_name(c)}", encoding="utf-8").read()
                           for c in (CMD_LLDP, CMD_BGP, CMD_ROUTE)}
    o = copy.deepcopy(healthy)
    del o["spine1"]
    checks = evaluate(intent, o)
    bgp_fails = [c for c in checks if c.area == "bgp" and c.status == "FAIL"]
    assert bgp_fails and not any("physical" in c.detail for c in bgp_fails)
