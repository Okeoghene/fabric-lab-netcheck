### 1.1 Topology
 
```
            spine1 (AS65000)             spine2 (AS65000)
          E0/1   E0/2   E0/3          E0/1   E0/2   E0/3
           |       \      \___________/ |      /      |
           |        \_______/   \_______|_____/       |
           |        /    \_________     |             |
          E0/1    E0/2    E0/1    E0/2  E0/1         E0/2
         leaf1 (AS65001)  leaf2 (AS65002)  leaf3 (AS65003)
          Lo1 = host       Lo1 = host       Lo1 = host
 
  Mgmt (OOB): Ethernet0/0 on every node → GNS3 built-in Ethernet switch "oob-sw"
              → GNS3 Cloud node bound to a host interface (laptop = 172.16.100.254)
```
 
**Cabling rule (deterministic, so it can be validated):** spine *S* port `Ethernet0/L` ↔ leaf *L* port `Ethernet0/S`.
In other words, a leaf's uplink port number = spine number, and a spine's downlink port number = leaf number.
 
### 1.2 Cutsheet (P2P links, /31 per RFC 3021, spine takes even address)
 
| Link | A end | Z end | Subnet | A IP | Z IP |
|---|---|---|---|---|---|
| L1 | spine1 Ethernet0/1 | leaf1 Ethernet0/1 | 10.1.1.0/31 | 10.1.1.0 | 10.1.1.1 |
| L2 | spine1 Ethernet0/2 | leaf2 Ethernet0/1 | 10.1.1.2/31 | 10.1.1.2 | 10.1.1.3 |
| L3 | spine1 Ethernet0/3 | leaf3 Ethernet0/1 | 10.1.1.4/31 | 10.1.1.4 | 10.1.1.5 |
| L4 | spine2 Ethernet0/1 | leaf1 Ethernet0/2 | 10.1.2.0/31 | 10.1.2.0 | 10.1.2.1 |
| L5 | spine2 Ethernet0/2 | leaf2 Ethernet0/2 | 10.1.2.2/31 | 10.1.2.2 | 10.1.2.3 |
| L6 | spine2 Ethernet0/3 | leaf3 Ethernet0/2 | 10.1.2.4/31 | 10.1.2.4 | 10.1.2.5 |
 
Encoding: `10.1.<spine>.<2×(leaf−1)>/31`, so any P2P address tells you which spine and which leaf it belongs to.
 
### 1.3 Addressing & ASN plan
 
| Device | Role | ASN | Lo0 (router-ID, /32) | Lo1 "host" subnet | Mgmt (Ethernet0/0, VRF MGMT) |
|---|---|---|---|---|---|
| spine1 | spine | 65000 | 10.0.0.1 | — | 172.16.100.1/24 |
| spine2 | spine | 65000 | 10.0.0.2 | — | 172.16.100.2/24 |
| leaf1 | leaf | 65001 | 10.0.0.11 | 10.2.1.1/24 | 172.16.100.11/24 |
| leaf2 | leaf | 65002 | 10.0.0.12 | 10.2.2.1/24 | 172.16.100.12/24 |
| leaf3 | leaf | 65003 | 10.0.0.13 | 10.2.3.1/24 | 172.16.100.13/24 |
| laptop (netcheck, Prometheus) | OOB host | — | — | — | 172.16.100.254/24 |
 
The mgmt host octet matches Lo0. 172.16.100.0/24 is chosen so it can't overlap the fabric (10.x) or a typical home LAN (192.168.x).
 
| Block | Purpose |
|---|---|
| 10.0.0.0/24 | Router loopbacks (Lo0) |
| 10.1.0.0/16 | Fabric P2P /31s |
| 10.2.0.0/16 | Leaf "host" subnets (Lo1, one /24 per leaf) |
| 172.16.100.0/24 (VRF MGMT) | OOB only, never advertised into BGP |
 
### 1.4 Design decisions (and why: be ready to defend each)
 
| Decision | Why | Alternative + trade-off |
|---|---|---|
| eBGP per link, no IGP (RFC 7938) | One protocol, explicit policy per hop, failures stay local (no LSA flooding), proven at hyperscale | OSPF/IS-IS underlay + iBGP: fine at small scale, but flooding domain and SPF churn grow with fabric size |
| Spines share AS65000 | Leaf→spine→leaf→spine paths are rejected by AS-path loop check, so no valley paths and no path hunting. Both spines present the same AS path, so plain `maximum-paths` gives ECMP | Unique ASN per spine: needs `bgp bestpath as-path multipath-relax`, and the loop protection is weaker |
| Unique ASN per leaf | A leaf prefix is identified by its origin AS; simple to debug | At scale: 4-byte private ASNs (4200000000+ per RFC 6996), or reuse an ASN per rack with `allowas-in` |
| /31 P2P | Halves address usage; standard in fabrics | BGP unnumbered (IPv6 link-local / RFC 5549): zero P2P addressing, but not on IOU → parked |
| BFD 300 ms × 3 (lab) | Virtual CPU jitter causes false flaps at 50–100 ms. On direct links, loss of light already drops the session; BFD catches **gray / unidirectional** failures where the link stays up | Production: 100–300 ms × 3 with hardware offload, or micro-BFD on LAGs |
| Mgmt in VRF MGMT via OOB | Tool access survives a fabric outage and mgmt routes never leak into the fabric | In-band mgmt: one fabric bug locks you out |
| LLDP on, CDP off | Vendor-neutral; LLDP is what validates cabling against the cutsheet | — |
| Router-class IOU image for leaf/spine | All fabric ports are routed /31s; no L2 needed. Real leaves/spines run routed ports too | IOU L2 / IOSvL2: fine if L3 lacks a feature, but IOSvL2 renames ports (Gi0/x) |
 
**Expected healthy state (the `validate` intent):** 6 BGP sessions (spines 3 each, leaves 2 each), 6 BFD sessions, 12 LLDP adjacencies (6 links × 2 ends) matching the cutsheet, every leaf sees **2 next-hops** to each remote leaf's Lo1, and every Lo1 can ping every other Lo1.
 
---