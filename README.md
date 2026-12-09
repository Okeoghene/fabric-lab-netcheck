# fabric-lab-netcheck

A 2-spine / 3-leaf eBGP leaf-spine fabric (GNS3 + Cisco IOU) and **`netcheck`**, a Python tool that does
what an engineer would otherwise do by hand over SSH: validate the fabric against its source of truth,
judge every link's health, tell *why* a link is broken, and repair it safely (drain → RMA → undrain → verify).

Everything below was run against the live lab; the outputs are real.

```
            spine1 (AS65000)             spine2 (AS65000)
          E0/1   E0/2   E0/3          E0/1   E0/2   E0/3
           |       \      \___________/ |      /      |
           |        \_______/   \_______|_____/       |
           |        /    \_________     |             |
          E0/1    E0/2    E0/1    E0/2  E0/1         E0/2
         leaf1 (AS65001)  leaf2 (AS65002)  leaf3 (AS65003)
          Lo1 = host       Lo1 = host       Lo1 = host
   eBGP per link (RFC 7938) · /31 P2P · BFD 300 ms × 3 · ECMP 2 paths · OOB mgmt in VRF MGMT
```

## The four commands

| Command | Question it answers |
|---|---|
| `netcheck validate` | Is the fabric **built** the way intent says? (LLDP vs cutsheet, BGP sessions + prefix counts, ECMP, host-to-host reachability) |
| `netcheck links` | Is each link **working right now**, and if not, **what kind of fault** is it? |
| `netcheck run "<show cmd>"` | Run a read-only command across the fleet, in parallel, with safety rails |
| `netcheck repair --link Lx` | Take a bad link out of service safely, track the optic RMA, put it back and prove it's fixed |

### `validate`: built right?
```
  lldp    12/12 pass
  bgp     12/12 pass
  ecmp    6/6 pass
  reach   6/6 pass

VALIDATE: PASS  (36 pass, 0 fail, 0 warn)
```

### `links`: working right now, and what kind of fault?
Each link is judged from both ends: interface state, BFD (does it forward?), BGP state and uptime,
policy (does the spine receive what the leaf originates?), and error-counter **deltas** over a sampling
interval (rates, not lifetime totals). Then every unhealthy link gets a **class**, because the class
decides the response. Three faults injected on the live lab:

| Injected fault | `links` verdict |
|---|---|
| Suspend L3 in GNS3 | `PHYSICAL: forwarding broken (BFD down on leaf3, spine1): optic, fibre or port` |
| `route-map LEAF-OUT deny 1` on leaf3 | `CONFIG: link and session up but routes missing: routing policy` on L3 **and** L6 |
| Stop spine2 | `DEVICE-POWER: spine2 unreachable on OOB AND leaf1 sees the session down` on L4–L6 (one fault, not three) |

Not staged: the lab host stalled and every BFD session on all five devices timed out within 13 ms.
`links` reported it as **COMMON-CAUSE** ("6 links on 5 devices re-established within 6 s of each other:
shared cause, not a link fault").

| Class | Evidence | Response |
|---|---|---|
| physical | interface or BFD down on one link | drain + optic/fibre repair |
| config | BFD up but BGP down, or prefixes missing | roll back the change; don't touch optics |
| device-power | unreachable on OOB **and** peers see it down | one device fault; its links are symptoms |
| device | answers on OOB but every fabric link is down | line card / forwarding plane |
| mgmt-only | unreachable on OOB, peers still up | fix OOB; **don't drain** |
| common-cause | many links re-established within 60 s | shared host / power / CPU event |
| maintenance | `Idle (Admin)` / admin shutdown | planned work |
| gray | up, but errors rising / one-way BFD / single flap | watch, then drain |

`netcheck links --report report.md` also writes a Markdown report: summary, faults with the recommended
action, evidence, and open repairs/tickets.

### `repair`: safe change, live-tested on L5
```
[2] safety
  leaf2 other uplink L2: healthy
  snapshot: neighbour 10.1.2.2 route-map out=LEAF-OUT in=None (router bgp)
[4] ticket NC-0001 (opened)
[5] soft drain
  waiting: traffic off the link: leaf2 -> 10.2.1.0/24 still via spine2 (2 paths); ...
  ok: traffic off the link: all leaves avoid spine2 for leaf2, host reachable
[6] hard drain
  ok: host still reachable after shutdown: all leaves avoid spine2 for leaf2, host reachable
DRAINED. L5 carries no traffic. Next: replace optic MOCK-SR-0010 (leaf2 Ethernet0/2), then ...
```
```
[2] verify (BGP takes a while to come back: fail fast, recover slowly)
  ok: L5 back in service: BGP up, ECMP 2 everywhere, L5 degraded (recent flap only, expected after undrain)
DONE: L5 back in service, NC-0001 closed.
```
Afterwards, leaf2's BGP config was identical to the pre-change snapshot, line for line.

The `waiting:` line is the point of polling: the remote leaves dropped spine2 at once (outbound
AS-path prepend), but leaf2's own inbound local-pref change needed a route refresh. A single check
would have hard-drained while leaf2 was still sending traffic over the link.

**Flow:** detect → safety → isolate (DOM) → ticket → soft drain (AS-path prepend ×3 out, local-pref 50 in)
→ **prove** traffic moved on every leaf → `neighbor shutdown` → optic `rma_requested` → *(human swaps the part)*
→ `--complete`: undrain from the snapshot → poll until BGP + ECMP + link health are back → close ticket.

## Safety rails
- **Dry-run by default** for `repair`; `run` is **read-only** (only `show`/`ping`/`traceroute` pass).
- `run --max-devices` refuses large blast radii **before** credentials are even read.
- `repair` refuses if the leaf's other uplink isn't healthy, if another drain is active anywhere in the
  fabric (one at a time), or if the neighbour is already shut.
- Soft drain not proven → automatic rollback. Verify fails after undrain → automatic **re-drain**.
- Undrain restores a **snapshot** taken before the change, not an assumed config.
- Config pushes raise on `% Invalid input`: a half-applied change is never silent.
- Optic lifecycle is a state machine (in_service → degraded → drained → rma_requested → replaced);
  illegal jumps (e.g. RMA an optic still carrying traffic) are refused.
- Tickets are deduplicated by fault fingerprint (fabric | link | optic serials).
- Parallel SSH with per-device timeouts, a session-start rate limit and partial-failure isolation.
- Credentials only from environment / `.env`; nothing secret in the repo.

## Quick start (Windows PowerShell)
```
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .[dev]
copy .env.example .env          # then set NETCHECK_USER / NETCHECK_PASS
python -m pytest -q             # offline, no lab needed
netcheck validate
netcheck links --interval 10 --report report.md
netcheck repair --link L5       # dry run: prints the plan and exact config, changes nothing
```
Lab setup (GNS3, IOU image, OOB network on VMware VMnet2): see [`lab/README.md`](lab/README.md).

## Source of truth
`intent/inventory.yaml` (devices, ASNs, loopbacks, expected ECMP/BFD/ping) and `intent/cabling.yaml`
(the cutsheet: 6 links, both ends, IPs, optic serials). `netcheck` only ever compares live state against
intent; it never learns "expected" from the network, or a miscabled link would become the truth.

## Tests
69 tests, all offline. Parsers and checks run against **real outputs captured from the lab**
(`tests/fixtures/`); `repair` runs end to end against a simulated fabric built from those fixtures, which
reacts to the config the tool pushes (drained neighbours lose ECMP paths, shutdown kills BGP/BFD).
The tests use a frozen copy of intent (`tests/intent/`), so updating the real cutsheet never breaks them.

## Honest limits
- Lab scale: 5 virtual routers on a laptop. Software BFD on a busy host produces real false positives
  (seen and classified as common-cause above); production would use hardware-offloaded BFD.
- IOU has no transceivers: optic serials and DOM readings are **mocked** (`MOCK-*`, optional `intent/dom.yaml`).
  The isolation logic is real; the readings are injected.
- Screen-scraping Cisco CLI over SSH. The next step is structured data (NETCONF/RESTCONF on a
  Catalyst 8000v, streaming telemetry with a Go collector).
- Tickets are JSON files behind an adapter interface; a Jira/ServiceNow adapter would implement the same three methods.

## Repo layout
```
intent/       source of truth (inventory + cutsheet)
lab/          GNS3 portable project export + device configs (no images)
netcheck/     cli, inventory, transport, parsers, run, validate, links, report, repair/
tests/        69 offline tests + real fixtures + frozen intent
```
Built with Claude Code and GitHub Copilot as pair-programmers. I built and ran the lab, tested every
feature live against it, and can explain and defend every design decision.
