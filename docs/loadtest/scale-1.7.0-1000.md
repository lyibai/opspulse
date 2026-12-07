# OpsPulse load test - 1000 objects

Version 1.6.0 | 07/12/2026 11:10 | Python 3.13.18 | 2 CPU

Result: **PASS** - collection cycle (projected) 40 s of a 300 s interval; slowest console API p95 589 ms.

## Settings

| Objects | History | Slow | Timeouts | Timeout | Time scale | Users | Web load |
|---|---|---|---|---|---|---|---|
| 1000 | 24 h | 3% | 1% | 120s | 0.1 | 10 | 60s |

## Collection cycles

| Cycle | Workers | 95% of objects written (projected) | Whole round (projected) | Write | Alerts |
|---|---|---|---|---|---|
| 1 | 51 | 39.5 s | 153.7 s | 0.40 s | 0.06 s |
| 2 | 51 | 38.8 s | 153.2 s | 0.47 s | 0.05 s |

## Console APIs while collection is writing (10 users, 55 req/s)

| API | Requests | p50 | p95 | Max | Response |
|---|---|---|---|---|---|
| overview /api/latest | 1223 | 114 ms | 296 ms | 1041 ms | 116.6 KB |
| groups /api/groups | 303 | 196 ms | 441 ms | 1204 ms | 0.2 KB |
| history 72h, one object | 591 | 313 ms | 589 ms | 1205 ms | 2.7 KB |
| history 24h, all objects | 299 | 199 ms | 366 ms | 2317 ms | 446.7 KB |
| trend 30 days, one object | 298 | 111 ms | 282 ms | 1163 ms | 0.8 KB |
| trend summary 1 year | 325 | 75 ms | 208 ms | 1653 ms | 20.4 KB |
| digital twin list | 286 | 78 ms | 232 ms | 514 ms | 0.5 KB |

## Database

| Size | History rows | Seed time | Summaries |
|---|---|---|---|
| 963.1 MB | 288000 | 169.6 s | 2.2 s |


Projected size at the default retention (30 days of samples, 3 days of detail, detail hourly after 2 h): **5.1 GB** (snapshot 2277 B, trend values 99 B per sample).

Projected = simulated network time divided by the time scale; write, alert and web times are measured as is.
