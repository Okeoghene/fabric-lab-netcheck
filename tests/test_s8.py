"""S8 tests: fault classification. Each scenario is a fault we have seen (or staged) in the lab,
rebuilt from the real fixtures. The class decides the response, so it must be right."""
import copy
import re

import pytest

from netcheck.inventory import load_intent
from netcheck.links import (CMD_BFD, CMD_BGP, CMD_IF, COMMANDS, COMMON_CAUSE, CONFIG, DEVICE, DEVICE_POWER,
                            GRAY, HEALTHY, MAINTENANCE, MGMT_ONLY, PHYSICAL, assess, report)
from netcheck.run import fixture_name

FX = "tests/fixtures"


@pytest.fixture
def intent():
    return load_intent("tests/intent")


@pytest.fixture
def snap(intent):
    return {d.name: {c: open(f"{FX}/{d.name}/{fixture_name(c)}", encoding="utf-8").read() for c in COMMANDS}
            for d in intent.select()}


def bgp(s, dev, ip, updown=None, state=None):
    """Rewrite one neighbour row of `show ip bgp summary`: Up/Down and/or State/PfxRcd."""
    def fix(m):
        cols = m.group(0).split()
        if updown:
            cols[8] = updown
        if state is not None:
            cols[9:] = [state]
        return "  ".join(cols)
    s[dev][CMD_BGP] = re.sub(rf"(?m)^{re.escape(ip)}\s+4\s.*$", fix, s[dev][CMD_BGP])


def no_bfd(s, dev, ip):
    s[dev][CMD_BFD] = "\n".join(l for l in s[dev][CMD_BFD].split("\n") if not l.startswith(ip + " "))


def classes(intent, s, second=None, interval=0):
    return {r.link: r.fault for r in assess(intent, s, second or {}, flap_window=600, interval=interval)}


def test_real_intent_still_valid():
    load_intent("intent")          # the live cutsheet must always pass intent checks


def test_healthy_has_no_class(intent, snap):
    assert set(classes(intent, snap).values()) == {""}


def test_suspended_link_is_physical(intent, snap):
    # GNS3 suspend on L3: IOU interfaces stay up/up, BFD sessions vanish, BGP goes Active on both ends
    s = copy.deepcopy(snap)
    no_bfd(s, "spine1", "10.1.1.5"); no_bfd(s, "leaf3", "10.1.1.4")
    bgp(s, "spine1", "10.1.1.5", "00:00:12", "Active"); bgp(s, "leaf3", "10.1.1.4", "00:00:12", "Active")
    c = classes(intent, s)
    assert c["L3"] == PHYSICAL and c["L6"] == ""


def test_bad_route_map_is_config(intent, snap):
    # `route-map LEAF-OUT deny 5` on leaf3: sessions stay up, spines receive 0 of leaf3's 2 prefixes
    s = copy.deepcopy(snap)
    bgp(s, "spine1", "10.1.1.5", state="0"); bgp(s, "spine2", "10.1.2.5", state="0")
    res = {r.link: r for r in assess(intent, s, {}, interval=0)}
    assert res["L3"].fault == CONFIG and res["L6"].fault == CONFIG
    assert "routing policy" in res["L3"].evidence
    assert res["L1"].fault == "" and res["L4"].fault == ""   # other leaves unaffected


def test_bgp_down_with_bfd_up_is_config(intent, snap):
    # forwarding proven by BFD, so a dead BGP session is control-plane (e.g. wrong remote-as / password)
    s = copy.deepcopy(snap)
    bgp(s, "spine2", "10.1.2.5", "never", "Active")
    assert classes(intent, s)["L6"] == CONFIG


def test_stopped_spine_is_device_power(intent, snap):
    s = copy.deepcopy(snap)
    del s["spine2"]
    for leaf, ip in (("leaf1", "10.1.2.0"), ("leaf2", "10.1.2.2"), ("leaf3", "10.1.2.4")):
        no_bfd(s, leaf, ip); bgp(s, leaf, ip, "00:00:30", "Active")
    c = classes(intent, s)
    assert c["L4"] == c["L5"] == c["L6"] == DEVICE_POWER
    assert c["L1"] == c["L2"] == c["L3"] == ""


def test_oob_loss_is_mgmt_only(intent, snap):
    # spine2 unreachable over SSH, but every leaf still has BGP + BFD up to it: don't drain anything
    s = copy.deepcopy(snap)
    del s["spine2"]
    res = {r.link: r for r in assess(intent, s, {}, interval=0)}
    assert {res[l].fault for l in ("L4", "L5", "L6")} == {MGMT_ONLY}
    assert "don't drain" in res["L4"].evidence


def test_all_links_down_on_reachable_device_is_device(intent, snap):
    s = copy.deepcopy(snap)
    for ip, leaf, lip in (("10.1.1.1", "leaf1", "10.1.1.0"), ("10.1.1.3", "leaf2", "10.1.1.2"), ("10.1.1.5", "leaf3", "10.1.1.4")):
        no_bfd(s, "spine1", ip); bgp(s, "spine1", ip, "00:01:00", "Active")
        no_bfd(s, leaf, lip); bgp(s, leaf, lip, "00:01:00", "Active")
    c = classes(intent, s)
    assert c["L1"] == c["L2"] == c["L3"] == DEVICE


def test_drained_link_is_maintenance(intent, snap):
    # exactly what S7 left behind on L5: leaf2 'Idle (Admin)', spine2 'Idle', no BFD
    s = copy.deepcopy(snap)
    bgp(s, "leaf2", "10.1.2.2", "00:05:00", "Idle (Admin)"); bgp(s, "spine2", "10.1.2.3", "00:05:00", "Idle")
    no_bfd(s, "leaf2", "10.1.2.2"); no_bfd(s, "spine2", "10.1.2.3")
    res = {r.link: r for r in assess(intent, s, {}, interval=0)}
    assert res["L5"].fault == MAINTENANCE and "leaf2" in res["L5"].evidence


def test_crc_delta_is_gray(intent, snap):
    later = copy.deepcopy(snap)
    later["leaf3"][CMD_IF] = re.sub(r"(Ethernet0/1 is up.*?)(\d+) input errors, (\d+) CRC",
                                    r"\g<1>40 input errors, 40 CRC", later["leaf3"][CMD_IF], count=1, flags=re.S)
    assert classes(intent, snap, later, interval=10)["L3"] == GRAY


def test_fabric_wide_flap_is_common_cause(intent, snap):
    # the 7 Dec 10:23 event: every session re-established within ~13 s
    s = copy.deepcopy(snap)
    for l in intent.links:
        for end, peer in ((l.a, l.z), (l.z, l.a)):
            bgp(s, end.device, peer.ip, f"00:02:{10 + 2 * int(l.id[1]):02d}")
    res = assess(intent, s, {}, interval=0)
    assert {r.fault for r in res} == {COMMON_CAUSE}
    lines = []
    report(res, out=lines.append)
    assert any(l.startswith("FAULTS: common-cause") for l in lines)


def test_single_flap_is_gray(intent, snap):
    s = copy.deepcopy(snap)
    bgp(s, "leaf2", "10.1.1.2", "00:01:10"); bgp(s, "spine1", "10.1.1.3", "00:01:10")
    c = classes(intent, s)
    assert c["L2"] == GRAY and [k for k, v in c.items() if v] == ["L2"]


def test_report_prints_class(intent, snap):
    s = copy.deepcopy(snap)
    del s["spine2"]
    lines = []
    report(assess(intent, s, {}, interval=0), out=lines.append)
    assert any("class: MGMT-ONLY" in l for l in lines)


def test_flaps_far_apart_are_not_common_cause(intent, snap):
    s = copy.deepcopy(snap)
    for l in intent.links:
        for end, peer in ((l.a, l.z), (l.z, l.a)):
            bgp(s, end.device, peer.ip, "00:01:00" if l.id < "L4" else "00:08:00")
    assert COMMON_CAUSE not in set(classes(intent, s).values())


def test_planned_ticket_wording_and_timestamps(intent, tmp_path):
    from tests.test_s7 import FakeFabric, make_ctx
    from netcheck.repair.workflow import OK, start
    ctx, _ = make_ctx(intent, FakeFabric(intent), tmp_path)
    assert start(ctx, "L5", execute=True, force=True) == OK
    t = ctx.tickets.get("NC-0001")
    assert "planned maintenance" in t.title and t.events[0]["text"].startswith("planned maintenance")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", t.events[0]["at"])
