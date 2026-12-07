# OpsPulse load test - 100 objects

Version 1.6.0 | 07/12/2026 10:34 | Python 3.13.18 | 2 CPU

Result: **PASS** - collection cycle (projected) 132 s of a 300 s interval; slowest console API p95 1328 ms.

## Settings

| Objects | History | Slow | Timeouts | Timeout | Time scale | Users | Web load |
|---|---|---|---|---|---|---|---|
| 100 | 24 h | 3% | 1% | 120s | 0.1 | 5 | 20s |

## Collection cycles

| Cycle | Workers | Network (projected) | Write | Alerts | Total (projected) |
|---|---|---|---|---|---|
| 1 | 8 | 132.3 s | 0.02 s | 0.01 s | 132.4 s |

## Console APIs (5 users, 32 req/s)

| API | Requests | p50 | p95 | Max | Response |
|---|---|---|---|---|---|
| overview /api/latest | 215 | 41 ms | 139 ms | 252 ms | 13.0 KB |
| groups /api/groups | 70 | 15 ms | 116 ms | 203 ms | 0.2 KB |
| history 72h, one object | 121 | 39 ms | 114 ms | 141 ms | 3.4 KB |
| history 24h, all objects | 61 | 1029 ms | 1328 ms | 1437 ms | 295.2 KB |
| trend 30 days, one object | 75 | 14 ms | 97 ms | 120 ms | 1.2 KB |
| trend summary 1 year | 68 | 201 ms | 473 ms | 527 ms | 2.5 KB |
| digital twin list | 58 | 39 ms | 161 ms | 163 ms | 0.5 KB |

## Database

| Size | History rows | Seed time | Summaries |
|---|---|---|---|
| 94.1 MB | 28800 | 16.2 s | 0.2 s |

Projected = simulated network time divided by the time scale; write, alert and web times are measured as is.
