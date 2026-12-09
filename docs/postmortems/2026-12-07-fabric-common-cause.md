# Postmortem: fabric-wide BFD flap (common-cause), 2026-12-07

## Summary
On 2026-12-07, `netcheck links` reported a fabric-wide common-cause event: BFD sessions on multiple leaf-spine links went down and recovered within the same ~13 ms window, with no configuration or topology change made beforehand. Root cause could not be conclusively proven. The leading hypothesis — host-level resource contention on the machine running the GNS3 VM — was acted on and the event has not recurred since.

## Impact
- Scope: fabric-wide. BFD_SESS_DOWN logged on spine2, leaf2 and leaf3 within the same ~13 ms window, consistent with a single common trigger rather than a cascading link-by-link failure.
- Duration: sub-second at the protocol level (lab BFD detect timer ≈900 ms, software-based, no hardware offload).
- Service impact: none — lab environment, no production traffic.

## Timeline (UTC, device clock verified against system time)
- `10:23:37` — BFD_SESS_DOWN logged simultaneously across spine2/leaf2/leaf3.
- `netcheck links` classified the event as `COMMON-CAUSE` (≥3 links flapping within a 60 s window).
- GNS3 VM uptime checked and confirmed continuous (no VM crash/restart in this window) — ruled out as cause.
- `netcheck links` re-run: fabric returned to 6/6 healthy without intervention; no drain/repair action was taken or warranted.
- Following day — primary browser switched (Chrome → Edge); GNS3 VM memory allocation fixed at 8 GB.
- No recurrence since.

## Detection
Caught by `netcheck`'s own fault classifier (common-cause detection: ≥3 links, 60 s window), not by manual observation or a missed alert.

## Root cause analysis
- The lab's BFD detect timers are software-based (300 ms × 3), which makes them more sensitive to host scheduling jitter than hardware-offloaded BFD would be in production.
- Leading hypothesis: host CPU/memory contention from background applications competing with the GNS3 VM for scheduling, momentarily delaying BFD hello processing across all sessions at once.
- Retroactive investigation (Windows Reliability Monitor) did not produce conclusive evidence either way.
- No host-level resource telemetry (CPU/memory graphing) was running at the time of the event, so the hypothesis could not be confirmed live.

## Action items
| Action | Type | Status |
|---|---|---|
| Switch primary browser from Chrome to Edge | Prevent | Done — no recurrence since |
| Fix/limit GNS3 VM memory allocation to 8 GB | Prevent | Done — no recurrence since |
| Add host-level resource monitoring alongside fabric checks | Detect faster | Not implemented — tracked in `lab-build-plan.md` parking lot |
| Distinguish device "reboot" from "stall" by uptime when reporting common-cause | Detect faster | Not implemented — tracked in `lab-build-plan.md` parking lot |

## Lessons
Root cause was not conclusively provable after the fact. Rather than treat that as a dead end, the strongest evidenced hypothesis was acted on as a testable mitigation, and recurrence has been tracked since. The two changes made (browser switch, VM memory limit) were not isolated from each other, so this does not prove which one mattered — an accepted limitation in a single-host lab, flagged here rather than left implicit.
