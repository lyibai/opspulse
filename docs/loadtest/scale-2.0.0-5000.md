# OpsPulse load test - 5000 objects

Version 2.0.0 | 07/12/2026 11:56 | Python 3.13.18 | 2 CPU

Result: **PASS** - collection cycle (projected) 1 s of a 300 s interval; slowest console API p95 467 ms.

## Settings

| Objects | History | Slow | Timeouts | Timeout | Time scale | Users | Web load | Rounds during web load |
|---|---|---|---|---|---|---|---|---|
| 5000 | 24 h | 3% | 1% | 120s | 0.1 | 10 | 90s | every 60s (real: 300 s) |

## Collection cycles

| Cycle | Workers | 95% of objects written (projected) | Whole round (projected) | Write | Alerts |
|---|---|---|---|---|---|
| 1 | 8 | 0.8 s | 0.8 s | 0.00 s | 0.33 s |

## Console APIs while collection is writing (10 users, 106 req/s, web processes CPU 173% of one core, 2 read workers)

| API | Requests | p50 | p95 | Max | Response |
|---|---|---|---|---|---|
| overview /api/latest (incremental) | 3521 | 18 ms | 125 ms | 1257 ms | 585.6 KB |
| groups /api/groups | 885 | 158 ms | 416 ms | 1207 ms | 0.2 KB |
| history 72h, one object | 1704 | 184 ms | 467 ms | 1057 ms | 3.8 KB |
| history 24h, all objects | 876 | 23 ms | 97 ms | 3790 ms | 2132.4 KB |
| trend 30 days, one object | 873 | 47 ms | 141 ms | 622 ms | 1.2 KB |
| trend summary 1 year | 869 | 19 ms | 72 ms | 3184 ms | 99.8 KB |
| digital twin list | 868 | 34 ms | 111 ms | 926 ms | 0.5 KB |

## Database

| Size | History rows | Seed time | Summaries |
|---|---|---|---|
| 4725.5 MB | 1440000 | 105.8 s | 15.6 s |

Collector nodes: 10, each object uploaded once per round through the node API; upload of all 5000 objects took 1.5 s on average, 1.9 s at most (2 rounds during the web load).

Projected size at the default retention (30 days of samples, 3 days of detail, detail hourly after 2 h): **25.6 GB** (snapshot 2268 B, trend values 98 B per sample).

Projected = simulated network time divided by the time scale; write, alert and web times are measured as is.
