# OpsPulse load test - 1000 objects

Version 1.6.0 | 07/12/2026 10:34 | Python 3.13.18 | 2 CPU

Result: **FAIL** - collection cycle (projected) 428 s of a 300 s interval; slowest console API p95 7849 ms.

## Settings

| Objects | History | Slow | Timeouts | Timeout | Time scale | Users | Web load |
|---|---|---|---|---|---|---|---|
| 1000 | 12 h | 3% | 1% | 120s | 0.1 | 5 | 30s |

## Collection cycles

| Cycle | Workers | Network (projected) | Write | Alerts | Total (projected) |
|---|---|---|---|---|---|
| 1 | 8 | 427.7 s | 0.14 s | 0.05 s | 427.9 s |

## Console APIs (5 users, 5 req/s)

| API | Requests | p50 | p95 | Max | Response |
|---|---|---|---|---|---|
| overview /api/latest | 60 | 275 ms | 720 ms | 939 ms | 116.6 KB |
| groups /api/groups | 23 | 103 ms | 601 ms | 660 ms | 0.2 KB |
| history 72h, one object | 26 | 104 ms | 623 ms | 666 ms | 1.4 KB |
| history 24h, all objects | 15 | 6031 ms | 7849 ms | 7849 ms | 1493.3 KB |
| trend 30 days, one object | 21 | 13 ms | 62 ms | 452 ms | 0.5 KB |
| trend summary 1 year | 14 | 1979 ms | 2843 ms | 2843 ms | 22.3 KB |
| digital twin list | 10 | 233 ms | 501 ms | 501 ms | 0.5 KB |

## Database

| Size | History rows | Seed time | Summaries |
|---|---|---|---|
| 475.4 MB | 144000 | 80.3 s | 1.1 s |

Projected = simulated network time divided by the time scale; write, alert and web times are measured as is.
