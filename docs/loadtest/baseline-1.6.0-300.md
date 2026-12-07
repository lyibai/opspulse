# OpsPulse load test - 300 objects

Version 1.6.0 | 07/12/2026 10:34 | Python 3.13.18 | 2 CPU

Result: **FAIL** - collection cycle (projected) 177 s of a 300 s interval; slowest console API p95 4048 ms.

## Settings

| Objects | History | Slow | Timeouts | Timeout | Time scale | Users | Web load |
|---|---|---|---|---|---|---|---|
| 300 | 24 h | 3% | 1% | 120s | 0.1 | 5 | 20s |

## Collection cycles

| Cycle | Workers | Network (projected) | Write | Alerts | Total (projected) |
|---|---|---|---|---|---|
| 1 | 8 | 177.0 s | 0.05 s | 0.02 s | 177.1 s |

## Console APIs (5 users, 10 req/s)

| API | Requests | p50 | p95 | Max | Response |
|---|---|---|---|---|---|
| overview /api/latest | 74 | 102 ms | 165 ms | 526 ms | 34.5 KB |
| groups /api/groups | 26 | 33 ms | 405 ms | 427 ms | 0.2 KB |
| history 72h, one object | 37 | 69 ms | 389 ms | 410 ms | 4.0 KB |
| history 24h, all objects | 22 | 3366 ms | 4048 ms | 4141 ms | 886.2 KB |
| trend 30 days, one object | 26 | 16 ms | 33 ms | 40 ms | 1.2 KB |
| trend summary 1 year | 19 | 624 ms | 1251 ms | 1251 ms | 6.5 KB |
| digital twin list | 14 | 112 ms | 474 ms | 474 ms | 0.5 KB |

## Database

| Size | History rows | Seed time | Summaries |
|---|---|---|---|
| 285.4 MB | 86400 | 48.4 s | 0.6 s |

Projected = simulated network time divided by the time scale; write, alert and web times are measured as is.
