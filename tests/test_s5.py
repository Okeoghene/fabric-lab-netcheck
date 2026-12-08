"""S5 tests: parsers against REAL lab output, and validate against injected faults (offline)."""
import copy

import pytest

from netcheck.inventory import load_intent
from netcheck.parsers import norm_intf, parse_bgp_summary, parse_lldp_neighbors, parse_ping, parse_route_bgp
from netcheck.validate import CMD_BGP, CMD_LLDP, CMD_ROUTE, FAIL, PASS, evaluate, load_fixtures, ping_cmd, report

FX = "tests/fixtures"


@pytest.fixture
def intent():
    return load_intent("tests/intent")


@pytest.fixture
def healthy(intent):
    """Real outputs from the lab, plus synthetic successful pings (pings aren't in the fixtures)."""
    outs = load_fixtures(intent, FX)
    for leaf in intent.select(role="leaf"):
        for other in intent.select(role="leaf"):
            if other.name != leaf.name:
                outs[leaf.name][ping_cmd(other.host_ip, 5, "Loopback1")] = (
                    "Type escape sequence to abort.\r\n.!!!!\r\nSuccess rate is 80 percent (4/5), round-trip min/avg/max = 1/1/2 ms")
    return outs


def failed(checks, area=None):
    return [c for c in checks if c.status == FAIL and (area is None or c.area == area)]


# ---------------- parsers on real output ----------------
def test_norm_intf():
    assert norm_intf("Et0/1") == "Ethernet0/1"
    assert norm_intf("Ethernet0/1") == "Ethernet0/1"
    assert norm_intf("Gi1/0/48") == "GigabitEthernet1/0/48"


def test_lldp_parser_real(intent):
    rows = parse_lldp_neighbors(open(f"{FX}/spine1/show_lldp_neighbors.txt").read())
    assert {"local": "Ethernet0/2", "neighbor": "leaf2", "port": "Ethernet0/1"} in rows
    assert len(rows) == 3


def test_bgp_parser_real():
    s = parse_bgp_summary(open(f"{FX}/leaf1/show_ip_bgp_summary.txt").read())
    assert s["10.1.1.0"]["established"] and s["10.1.1.0"]["prefixes"] == 5 and s["10.1.1.0"]["asn"] == 65000


def test_bgp_parser_states():
    text = "10.1.1.0        4        65000       0       0        1    0    0 never    Active\r\n" \
           "10.1.2.0        4        65000       0       0        1    0    0 00:00:05 Idle (Admin)"
    s = parse_bgp_summary(text)
    assert not s["10.1.1.0"]["established"] and s["10.1.1.0"]["state"] == "Active"
    assert s["10.1.2.0"]["state"] == "Idle (Admin)"


def test_route_parser_real_ecmp():
    r = parse_route_bgp(open(f"{FX}/leaf1/show_ip_route_bgp.txt").read())
    assert sorted(r["10.2.3.0/24"]) == ["10.1.1.0", "10.1.2.0"]
    assert r["10.0.0.1/32"] == ["10.1.1.0"]          # spine loopbacks: single path, by design


def test_ping_parser():
    assert parse_ping("!!!!!\nSuccess rate is 100 percent (5/5), round-trip")["received"] == 5
    assert parse_ping("% Invalid input") is None


# ---------------- validate: healthy ----------------
def test_healthy_fabric_passes(intent, healthy):
    checks = evaluate(intent, healthy)
    assert not failed(checks)
    assert sum(c.status == PASS for c in checks) == 36   # 12 lldp + 12 bgp + 6 ecmp + 6 reach
    assert report(checks, out=lambda *_: None) == 0


# ---------------- validate: injected faults ----------------
def test_swapped_uplinks_detected_with_root_cause(intent, healthy):
    o = copy.deepcopy(healthy)
    # leaf2's two uplinks swapped: Et0/1 now lands on spine2 Et0/2, Et0/2 on spine1 Et0/2
    o["leaf2"][CMD_LLDP] = o["leaf2"][CMD_LLDP].replace(
        "spine1.lab.local    Et0/1", "XX").replace(
        "spine2.lab.local    Et0/2", "spine1.lab.local    Et0/2").replace("XX", "spine2.lab.local    Et0/1")
    # different /31s on each end now, so both of leaf2's sessions are down
    o["leaf2"][CMD_BGP] = "\n".join(l[:-len("        5")] + "   Active" if l.endswith("        5") else l
                                     for l in o["leaf2"][CMD_BGP].splitlines())
    checks = evaluate(intent, o)
    lldp = failed(checks, "lldp")
    assert any("SWAPPED" in c.detail for c in lldp)
    assert {c.link for c in lldp if c.subject.startswith("leaf2 Ethernet0/") and "SWAPPED" not in c.detail} == {"L2", "L5"}
    bgp = failed(checks, "bgp")
    assert bgp and all("likely cause: LLDP failure" in c.detail for c in bgp if c.subject.startswith("leaf2"))
    assert report(checks, out=lambda *_: None) == 1


def test_bgp_session_down(intent, healthy):
    o = copy.deepcopy(healthy)
    o["leaf3"][CMD_BGP] = o["leaf3"][CMD_BGP].replace("00:43:45        5", "never    Idle", 1)
    bgp = failed(evaluate(intent, o), "bgp")
    assert len(bgp) == 1 and "NOT ESTABLISHED" in bgp[0].detail and bgp[0].link in ("L3", "L6")


def test_wrong_prefix_count(intent, healthy):
    o = copy.deepcopy(healthy)
    o["leaf1"][CMD_BGP] = o["leaf1"][CMD_BGP].replace("        5", "        3", 1)
    bgp = failed(evaluate(intent, o), "bgp")
    assert len(bgp) == 1 and "3 prefixes, expected 5" in bgp[0].detail


def test_ecmp_one_path_missing(intent, healthy):
    o = copy.deepcopy(healthy)
    lines = o["leaf1"][CMD_ROUTE].splitlines()
    # drop the second next hop for 10.2.3.0/24
    idx = next(i for i, l in enumerate(lines) if l.startswith("B        10.2.3.0/24"))
    del lines[idx + 1]
    o["leaf1"][CMD_ROUTE] = "\n".join(lines)
    ecmp = failed(evaluate(intent, o), "ecmp")
    assert len(ecmp) == 1 and "1/2 paths" in ecmp[0].detail and "missing via" in ecmp[0].detail


def test_degraded_ping(intent, healthy):
    o = copy.deepcopy(healthy)
    o["leaf2"][ping_cmd("10.2.3.1", 5, "Loopback1")] = "!.!.!\r\nSuccess rate is 60 percent (3/5)"
    reach = failed(evaluate(intent, o), "reach")
    assert len(reach) == 1 and "DEGRADED" in reach[0].detail


def test_first_ping_loss_is_tolerated(intent, healthy):
    # '.!!!!' (ARP on first packet) must PASS: min_success is 4 of 5
    assert not failed(evaluate(intent, healthy), "reach")


def test_device_not_collected(intent, healthy):
    o = copy.deepcopy(healthy)
    del o["spine2"]
    checks = evaluate(intent, o)
    assert any(c.subject.startswith("spine2") and "not collected" in c.detail for c in failed(checks, "lldp"))
    assert report(checks, out=lambda *_: None) == 1
