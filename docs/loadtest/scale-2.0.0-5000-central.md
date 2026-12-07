# OpsPulse load test - 5000 objects

Version 2.0.0 | 07/12/2026 12:02 | Python 3.13.18 | 2 CPU

Result: **PASS** - collection cycle (projected) 135 s of a 300 s interval; slowest console API p95 494 ms.

## Settings

| Objects | History | Slow | Timeouts | Timeout | Time scale | Users | Web load | Rounds during web load |
|---|---|---|---|---|---|---|---|---|
| 5000 | 24 h | 3% | 1% | 120s | 0.1 | 10 | 90s | every 60s (real: 300 s) |

## Collection cycles

| Cycle | Workers | 95% of objects written (projected) | Whole round (projected) | Write | Alerts |
|---|---|---|---|---|---|
| 1 | 96 | 134.7 s | 259.2 s | 1.86 s | 0.32 s |

## Console APIs while collection is writing (10 users, 97 req/s, web processes CPU 163% of one core, 2 read workers)

| API | Requests | p50 | p95 | Max | Response |
|---|---|---|---|---|---|
| overview /api/latest (incremental) | 3224 | 19 ms | 199 ms | 1440 ms | 569.7 KB |
| groups /api/groups | 810 | 165 ms | 416 ms | 1345 ms | 0.2 KB |
| history 72h, one object | 1578 | 190 ms | 494 ms | 1185 ms | 4.0 KB |
| history 24h, all objects | 808 | 23 ms | 110 ms | 3715 ms | 2137.7 KB |
| trend 30 days, one object | 805 | 49 ms | 156 ms | 410 ms | 1.2 KB |
| trend summary 1 year | 801 | 16 ms | 83 ms | 3354 ms | 100.2 KB |
| digital twin list | 793 | 35 ms | 295 ms | 1156 ms | 0.5 KB |

## Database

| Size | History rows | Seed time | Summaries |
|---|---|---|---|
| 4741.2 MB | 1440000 | 99.9 s | 14.8 s |


Projected size at the default retention (30 days of samples, 3 days of detail, detail hourly after 2 h): **25.6 GB** (snapshot 2268 B, trend values 98 B per sample).

Projected = simulated network time divided by the time scale; write, alert and web times are measured as is.
