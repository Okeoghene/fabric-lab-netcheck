"""S6 tests: `links` against REAL lab output plus injected faults (offline)."""
import copy
import re

import pytest

from netcheck.inventory import load_intent
from netcheck.links import CMD_BFD, CMD_BGP, CMD_IF, COMMANDS, DEGRADED, DOWN, HEALTHY, UNKNOWN, assess, report
from netcheck.parsers import parse_interfaces, uptime_seconds
from netcheck.run import EXIT_REFUSED, execute, fixture_name

FX = "tests/fixtures"


@pytest.fixture
def intent():
    return load_intent("tests/intent")


@pytest.fixture
def snap(intent):
    out = {}
    for d in intent.select():
        out[d.name] = {c: open(f"{FX}/{d.name}/{fixture_name(c)}", encoding="utf-8").read() for c in COMMANDS}
    return out


def by_link(results):
    return {r.link: r for r in results}


def set_counter(text, intf, field, value):
    """Rewrite one counter inside one interface block of `show interfaces`."""
    blocks = re.split(r"(?m)^(?=\S+ is (?:up|down|administratively down), line protocol)", text)
    for i, b in enumerate(blocks):
        if b.startswith(intf + " "):
            if field == "crc":
                b = re.sub(r"(\d+) input errors, (\d+) CRC", f"{value} input errors, {value} CRC", b)
            if field == "resets":
                b = re.sub(r"(\d+) interface resets", f"{value} interface resets", b)
            if field == "down":
                b = b.replace("is up, line protocol is up", "is down, line protocol is down", 1)
            blocks[i] = b
    return "".join(blocks)


# ---------- parsers ----------
def test_interfaces_parser_real():
    i = parse_interfaces(open(f"{FX}/leaf2/show_interfaces.txt", encoding="utf-8").read())
    assert i["Ethernet0/2"]["status"] == "up" and i["Ethernet0/2"]["crc"] == 0
    assert i["Ethernet0/3"]["status"] == "administratively down"


@pytest.mark.parametrize("text,secs", [("00:45:54", 2754), ("1d02h", 93600), ("2w3d", 1468800), ("never", None)])
def test_uptime(text, secs):
    assert uptime_seconds(text) == secs


# ---------- healthy ----------
def test_all_healthy(intent, snap):
    res = assess(intent, snap, {}, flap_window=600, interval=0)
    assert all(r.status == HEALTHY for r in res)
    assert report(res, out=lambda *_: None) == 0


# ---------- faults ----------
def test_interface_down(intent, snap):
    s = copy.deepcopy(snap)
    s["leaf2"][CMD_IF] = set_counter(s["leaf2"][CMD_IF], "Ethernet0/2", "down", 0)
    r = by_link(assess(intent, s, {}, interval=0))["L5"]
    assert r.status == DOWN and any("down/down" in x for x in r.reasons)


def test_crc_delta_is_degraded(intent, snap):
    later = copy.deepcopy(snap)
    later["leaf3"][CMD_IF] = set_counter(later["leaf3"][CMD_IF], "Ethernet0/1", "crc", 40)
    res = by_link(assess(intent, snap, later, interval=10))
    assert res["L3"].status == DEGRADED and any("+40 CRC in 10s" in x for x in res["L3"].reasons)
    assert res["L6"].status == HEALTHY          # leaf3's other uplink is fine


def test_flap_during_sampling(intent, snap):
    later = copy.deepcopy(snap)
    later["spine1"][CMD_IF] = set_counter(later["spine1"][CMD_IF], "Ethernet0/1", "resets", 3)
    assert by_link(assess(intent, snap, later, interval=10))["L1"].status == DEGRADED


def test_bfd_down(intent, snap):
    s = copy.deepcopy(snap)
    s["leaf1"][CMD_BFD] = s["leaf1"][CMD_BFD].replace("Up        Up        Et0/2", "Down      Down      Et0/2")
    r = by_link(assess(intent, s, {}, interval=0))["L4"]
    assert r.status == DOWN and any("BFD Down" in x for x in r.reasons)


def test_bgp_not_established(intent, snap):
    s = copy.deepcopy(snap)
    s["spine2"][CMD_BGP] = re.sub(r"(?m)^(10\.1\.2\.5 .*?)\S+\s+\d+\s*$", r"\1never    Active", s["spine2"][CMD_BGP])
    r = by_link(assess(intent, s, {}, interval=0))["L6"]
    assert r.status == DOWN and any("BGP Active" in x for x in r.reasons)


def test_recent_flap_from_bgp_uptime(intent, snap):
    s = copy.deepcopy(snap)
    s["leaf2"][CMD_BGP] = s["leaf2"][CMD_BGP].replace("00:43:43", "00:01:10", 1)
    r = by_link(assess(intent, s, {}, flap_window=600, interval=0))["L2"]
    assert r.status == DEGRADED and any("recent flap" in x for x in r.reasons)


def test_device_unreachable_is_unknown_not_healthy(intent, snap):
    s = copy.deepcopy(snap)
    del s["spine1"]
    res = by_link(assess(intent, s, {}, interval=0))
    assert {res[l].status for l in ("L1", "L2", "L3")} == {UNKNOWN}
    assert report(list(res.values()), out=lambda *_: None) == 1


# ---------- run: finished in S4, re-checked here ----------
def test_run_role_and_cap(intent):
    leaves = intent.select(role="leaf")
    assert [d.name for d in leaves] == ["leaf1", "leaf2", "leaf3"]
    assert execute(leaves, "show clock", None, max_devices=2, out=lambda *_: None) == EXIT_REFUSED
