"""S7 tests: repair end to end against a SIMULATED fabric (offline).

FakeFabric starts from the real lab fixtures and reacts to the config repair pushes:
drained neighbours lose ECMP paths, `neighbor shutdown` takes BGP/BFD down, undrain
brings the session back with a fresh uptime (a "recent flap"). So the tests prove the
workflow's decisions, not just that it sends strings.
"""
import re

import pytest

from netcheck.inventory import load_intent
from netcheck.links import COMMANDS
from netcheck.repair import drain as D
from netcheck.repair.optics import (DEGRADED, DRAINED, IN_SERVICE, INSTALLED, REPLACED, RMA_REQUESTED,
                                    IllegalTransition, RepairStore, isolate)
from netcheck.repair.tickets import JsonTicketer
from netcheck.repair.workflow import FAILED, OK, REFUSED, Ctx, complete, start
from netcheck.run import fixture_name

FX = "tests/fixtures"


class FakeFabric:
    def __init__(self, intent, af=True):
        self.intent, self.af = intent, af
        self.base = {d.name: {c: open(f"{FX}/{d.name}/{fixture_name(c)}", encoding="utf-8").read() for c in COMMANDS}
                     for d in intent.select()}
        self.drained = {}            # (leaf, peer_ip) -> "soft" | "hard"
        self.flapped = set()         # link ids whose BGP re-established recently
        self.crc = {}                # (device, interface) -> lifetime CRC count
        self.ignore_soft = False     # simulate a policy that doesn't take effect
        self.broken = set()          # links whose BGP stays down after undrain
        self.config_log = []

    # ---- helpers ----
    def uplinks(self, leaf):
        return [(l, l.peer_of(leaf).ip, l.peer_of(leaf).device) for l in self.intent.links_for(leaf)]

    def drained_spine(self, leaf):
        for (lf, ip), mode in self.drained.items():
            if lf == leaf and not (mode == "soft" and self.ignore_soft):
                return next(sp for _, pip, sp in self.uplinks(leaf) if pip == ip)
        return None

    def bgp_cfg(self, leaf):
        asn = self.intent.devices[leaf].asn
        lines = [f"router bgp {asn}", " bgp log-neighbor-changes"]
        pol = []
        for _, ip, _ in self.uplinks(leaf):
            lines += [f" neighbor {ip} remote-as 65000", f" neighbor {ip} fall-over bfd"]
            if self.drained.get((leaf, ip)) == "hard":
                lines.append(f" neighbor {ip} shutdown")
            pol.append(f" neighbor {ip} route-map LEAF-OUT out")
        if self.af:
            return "\n".join(lines + [" !", " address-family ipv4"] + [" " + p for p in pol] + [" exit-address-family"])
        return "\n".join(lines + pol)

    def routes(self, leaf):
        rows = ["Gateway of last resort is not set", ""]
        mine = self.drained_spine(leaf)
        for other in self.intent.select(role="leaf"):
            if other.name == leaf:
                continue
            theirs = self.drained_spine(other.name)
            nhs = [ip for _, ip, sp in self.uplinks(leaf) if sp not in (mine, theirs)]
            for prefix in (other.loopback0, other.host_subnet):
                if nhs:
                    rows.append(f"B        {prefix} [20/0] via {nhs[0]}, 00:42:55")
                    rows += [f"                     [20/0] via {nh}, 00:42:55" for nh in nhs[1:]]
        return "\n".join(rows)

    def link_to(self, dev, peer_ip):
        return next((l for l in self.intent.links_for(dev) if l.peer_of(dev).ip == peer_ip), None)

    def hard_down(self, dev, peer_ip):
        """Is the BGP session on this link shut (we only ever shut it from the leaf side)?"""
        link = self.link_to(dev, peer_ip)
        return bool(link) and any(mode == "hard" and self.link_to(leaf, ip) == link
                                  for (leaf, ip), mode in self.drained.items())

    def bgp(self, dev):
        out = []
        for line in self.base[dev][COMMANDS[1]].split("\n"):
            m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+4\s", line)
            if m:
                link = self.link_to(dev, m[1])
                if self.hard_down(dev, m[1]) or (link and link.id in self.broken):
                    line = re.sub(r"\S+\s+\S+\s*$", "00:00:03 Idle (Admin)", line)
                elif link and link.id in self.flapped:
                    line = re.sub(r"\S+(\s+\S+)\s*$", r"00:00:07\1", line)
            out.append(line)
        return "\n".join(out)

    def bfd(self, dev):
        return "\n".join(l for l in self.base[dev][COMMANDS[2]].split("\n")
                         if not any(self.hard_down(dev, ip) for ip in re.findall(r"^(\d+\.\d+\.\d+\.\d+)", l)))

    def interfaces(self, dev):
        text = self.base[dev][COMMANDS[0]]
        for (d, intf), n in self.crc.items():
            if d == dev:
                blocks = re.split(r"(?m)^(?=\S+ is (?:up|down|administratively down), line protocol)", text)
                text = "".join(re.sub(r"(\d+) input errors, (\d+) CRC", f"{n} input errors, {n} CRC", b)
                               if b.startswith(intf + " ") else b for b in blocks)
        return text

    # ---- Transport API ----
    def run(self, device, commands):
        out = {}
        for c in commands:
            if c == COMMANDS[0]:
                out[c] = self.interfaces(device.name)
            elif c == COMMANDS[1]:
                out[c] = self.bgp(device.name)
            elif c == COMMANDS[2]:
                out[c] = self.bfd(device.name)
            elif c == "show ip route bgp":
                out[c] = self.routes(device.name)
            elif c == D.SNAPSHOT_CMD:
                out[c] = self.bgp_cfg(device.name)
            elif c.startswith("ping"):
                out[c] = "!!!!!\nSuccess rate is 100 percent (5/5), round-trip min/avg/max = 1/1/2 ms"
            elif c.startswith("clear ip bgp"):
                out[c] = ""
            else:
                raise ValueError(f"unexpected command {c}")
        return out

    def configure(self, device, lines):
        self.config_log.append((device.name, list(lines)))
        leaf = device.name
        for line in lines:
            s = line.strip()
            m = re.match(r"^(no )?neighbor (\S+) (shutdown|route-map (\S+) (in|out))$", s)
            if not m:
                continue
            ip = m[2]
            if m[3] == "shutdown":
                if m[1]:
                    self.drained[(leaf, ip)] = "soft"     # session back, policy still on until restored
                    self.flapped.add(self.link_to(leaf, ip).id)
                else:
                    self.drained[(leaf, ip)] = "hard"
            elif m[4] == D.RM_OUT and not m[1]:
                self.drained.setdefault((leaf, ip), "soft")
            elif (m[4] == "LEAF-OUT" and not m[1]) or (m[4] == D.RM_OUT and m[1]):
                self.drained.pop((leaf, ip), None)
        return "ok"


@pytest.fixture
def intent():
    return load_intent("tests/intent")


@pytest.fixture
def fab(intent):
    return FakeFabric(intent)


def make_ctx(intent, fab, tmp_path, **kw):
    lines = []
    ctx = Ctx(intent=intent, transport=fab, store=RepairStore(tmp_path / "nc.db"),
              tickets=JsonTicketer(tmp_path / "tickets"), out=lines.append, sleep=lambda s: None,
              interval=0, timeout=0, workers=2, **kw)
    return ctx, lines


def fault(fab, device="leaf2", intf="Ethernet0/2", n=40):
    fab.crc[(device, intf)] = n          # L5 = spine2 Et0/2 <-> leaf2 Et0/2


# ---------- unit: state machine ----------
def test_optic_state_machine(intent, tmp_path):
    st = RepairStore(tmp_path / "x.db")
    link = intent.links[0]
    st.ensure(link, link.z)
    s = link.z.optic_serial
    for to in (DEGRADED, DRAINED, RMA_REQUESTED, REPLACED):
        st.move(s, to)
    assert st.state(s) == REPLACED
    with pytest.raises(IllegalTransition):
        st.move(s, IN_SERVICE)                       # a returned optic can't come back
    st.ensure(link, link.a)
    with pytest.raises(IllegalTransition):
        st.move(link.a.optic_serial, RMA_REQUESTED)  # can't RMA an optic still carrying traffic
    st.move(link.a.optic_serial, DEGRADED)
    st.move(link.a.optic_serial, DEGRADED)           # idempotent


# ---------- unit: tickets ----------
def test_ticket_dedupe(intent, tmp_path):
    t = JsonTicketer(tmp_path)
    link = intent.links[4]
    a, new_a = t.open_or_update("fp1", "L5", "crc")
    b, new_b = t.open_or_update("fp1", "L5", "crc again")
    assert new_a and not new_b and a.id == b.id
    t.close(a.id, "fixed")
    c, new_c = t.open_or_update("fp1", "L5", "back")
    assert new_c and c.id != a.id                    # closed tickets aren't reopened


# ---------- unit: DOM isolation ----------
def test_isolate(intent):
    l5 = next(l for l in intent.links if l.id == "L5")
    end, kind, _ = isolate(l5, {"MOCK-SR-0009": {"tx_dbm": -9.0}})
    assert kind == "optic" and end.optic_serial == "MOCK-SR-0009"      # weak spine laser
    end, kind, _ = isolate(l5, {"MOCK-SR-0010": {"rx_dbm": -6.0}})
    assert kind == "fibre" and end is None                             # 5 dB loss = fibre
    end, kind, _ = isolate(l5, {}, ["leaf2"])
    assert end.device == "leaf2"                                       # DOM fine -> CRC end


# ---------- unit: snapshot + config ----------
@pytest.mark.parametrize("af", [True, False])
def test_snapshot_and_undrain_restore(intent, af):
    fab = FakeFabric(intent, af=af)
    snap = D.snapshot(fab.bgp_cfg("leaf2"), "10.1.2.2")
    assert snap["found"] and snap["asn"] == 65002 and snap["out"] == "LEAF-OUT" and snap["af"] is af
    undo = D.undrain_config("10.1.2.2", snap)
    assert " neighbor 10.1.2.2 route-map LEAF-OUT out" in undo
    assert " no neighbor 10.1.2.2 route-map NETCHECK-DRAIN-IN in" in undo   # we added it, we remove it


def test_soft_drain_uses_intent_prefixes(intent):
    leaf = intent.devices["leaf2"]
    cfg = D.soft_drain_config(leaf, "10.1.2.2", {"asn": 65002, "af": True})
    assert "ip prefix-list NETCHECK-DRAIN-OUT seq 10 permit 10.2.2.0/24" in cfg
    assert " set as-path prepend 65002 65002 65002" in cfg


# ---------- workflow ----------
def test_healthy_link_nothing_to_do(intent, fab, tmp_path):
    ctx, out = make_ctx(intent, fab, tmp_path)
    assert start(ctx, "L5", execute=True) == OK
    assert not fab.config_log and "Nothing to repair" in "\n".join(out)


def test_dry_run_changes_nothing(intent, fab, tmp_path):
    fault(fab)
    ctx, out = make_ctx(intent, fab, tmp_path)
    assert start(ctx, "L5", execute=False) == OK
    text = "\n".join(out)
    assert "neighbor 10.1.2.2 route-map NETCHECK-DRAIN-OUT out" in text and "DRY RUN" in text
    assert not fab.config_log and not list((tmp_path / "tickets").glob("*.json"))


def test_refuse_when_other_uplink_unhealthy(intent, fab, tmp_path):
    fault(fab)
    fab.drained[("leaf2", "10.1.1.2")] = "hard"       # L2 (leaf2's other uplink) is down
    ctx, out = make_ctx(intent, fab, tmp_path)
    assert start(ctx, "L5", execute=True) == REFUSED
    assert not fab.config_log and "without a healthy path" in "\n".join(out)


def test_full_repair_cycle(intent, fab, tmp_path):
    fault(fab)
    ctx, out = make_ctx(intent, fab, tmp_path)
    assert start(ctx, "L5", execute=True) == OK, "\n".join(out)
    assert fab.drained[("leaf2", "10.1.2.2")] == "hard"
    assert ctx.store.state("MOCK-SR-0010") == RMA_REQUESTED                   # leaf2 optic, CRC end
    rep = ctx.store.active_repair("L5")
    tid = rep["ticket"]

    # second start on the same link is refused (no double drain)
    assert start(ctx, "L5", execute=True) == REFUSED
    # another link is refused too: one drain at a time
    fault(fab, "leaf3", "Ethernet0/1")
    assert start(ctx, "L3", execute=True) == REFUSED
    fab.crc.clear()                                                           # optic swapped: errors gone

    assert complete(ctx, "L5", execute=True) == REFUSED                       # needs --new-serial
    assert complete(ctx, "L5", execute=True, new_serial="NEW-SR-0099") == OK, "\n".join(out)
    assert ("leaf2", "10.1.2.2") not in fab.drained
    assert ctx.store.state("MOCK-SR-0010") == REPLACED
    assert ctx.store.state("NEW-SR-0099") == IN_SERVICE
    assert ctx.tickets.get(tid).status == "closed"
    assert ctx.store.active_repair("L5") is None
    assert "recent flap only" in "\n".join(out)


def test_soft_drain_not_proven_rolls_back(intent, fab, tmp_path):
    fault(fab)
    fab.ignore_soft = True
    ctx, out = make_ctx(intent, fab, tmp_path)
    assert start(ctx, "L5", execute=True) == FAILED
    assert ("leaf2", "10.1.2.2") not in fab.drained                          # rolled back
    assert not any("shutdown" in l and "no " not in l for _, ls in fab.config_log for l in ls)
    assert ctx.store.active_repair("L5") is None


def test_verify_failure_redrains(intent, fab, tmp_path):
    fault(fab)
    ctx, out = make_ctx(intent, fab, tmp_path)
    assert start(ctx, "L5", execute=True) == OK
    fab.crc.clear()
    fab.broken.add("L5")                                                      # BGP won't come back
    assert complete(ctx, "L5", execute=True, new_serial="NEW-SR-0099") == FAILED
    assert fab.drained[("leaf2", "10.1.2.2")] == "hard"                       # re-drained
    assert ctx.tickets.get(ctx.store.active_repair("L5")["ticket"]).status == "open"
