#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Long-term trend storage (1.5.0 / v2.19.0).

Raw snapshots stay for `snapshot_days` (at most a year, thinned to 10 minutes after a week). For the years after that
the collector keeps summaries in one table:

    rollups(kind, obj, res, ts, n, ok, v)
        kind  's' server, 'w' website
        obj   server id / site id
        res   3600 (hour, kept `hourly_days`) or 86400 (local calendar day, kept `daily_years`)
        n     samples in the bucket, ok = successful ones (availability = ok / n)
        v     JSON {field: [average, peak]} over the successful samples

Hours are built from the snapshots once they are complete, days from the hours once the local day is over. Each step
remembers how far it got (meta rollup_h / rollup_d); a fresh installation or an upgrade backfills from the oldest
snapshot a few months per run, so the collector is never held up for long.

Reading (`series`, `summary`) picks the resolution from the span asked for and joins the stored summaries with the
part that is not summarised yet (the current hour / day), so a chart always reaches "now".

Python 3.6+, standard library only; SQLite 3.7 compatible (no UPSERT, no WITHOUT ROWID).
"""
import json
import time

import monitor_db as mdb

HOUR, DAY = 3600, 86400
SERVER_FIELDS = ("cpu_pct", "mem_pct", "disk_pct", "disk_max", "load1", "net_rx_rate", "net_tx_rate", "tcp_est")
SITE_FIELDS = ("ms",)
SETTLE = 600                    # an hour is summarised 10 minutes after it ends (late collections)
BACKFILL_DAYS = 90              # per maintenance run
MAX_POINTS = 1500


def ensure_schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS rollups (
        kind TEXT NOT NULL, obj TEXT NOT NULL, res INTEGER NOT NULL, ts INTEGER NOT NULL,
        n INTEGER NOT NULL, ok INTEGER NOT NULL, v TEXT NOT NULL)""")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_rollups ON rollups(kind, res, obj, ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_rollups_ts ON rollups(res, ts)")


# ------------------------------------------------------------------ time helpers
def day_start(ts):
    """Local midnight at or before ts."""
    lt = time.localtime(ts)
    return int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))


def next_day(ts):
    lt = time.localtime(ts)
    return int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday + 1, 0, 0, 0, 0, 0, -1)))


def bucket_fn(res):
    if res >= DAY:
        return day_start
    return lambda t: int(t) - int(t) % res


# ------------------------------------------------------------------ accumulators
class Acc(object):
    """Average and peak per field over the successful samples, plus sample counts."""
    __slots__ = ("n", "ok", "f")

    def __init__(self):
        self.n, self.ok, self.f = 0, 0, {}

    def add_sample(self, ok, vals):
        self.n += 1
        if not ok:
            return
        self.ok += 1
        for k, x in vals.items():
            s = self.f.get(k)
            if s is None:
                self.f[k] = [x, 1, x]
            else:
                s[0] += x
                s[1] += 1
                if x > s[2]:
                    s[2] = x

    def add_summary(self, n, ok, v):
        """Merge a stored bucket (average weighted by its successful samples)."""
        self.n += n
        self.ok += ok
        w = max(ok, 1)
        for k, pair in v.items():
            try:
                avg, peak = float(pair[0]), float(pair[1])
            except (TypeError, ValueError, IndexError):
                continue
            s = self.f.get(k)
            if s is None:
                self.f[k] = [avg * w, w, peak]
            else:
                s[0] += avg * w
                s[1] += w
                if peak > s[2]:
                    s[2] = peak

    def values(self):
        return {k: [round(s[0] / s[1], 2), round(s[2], 2)] for k, s in self.f.items() if s[1]}


def _num(x):
    if x is None or x == "" or x == "?":
        return None
    try:
        v = float(str(x).rstrip("%"))
    except (TypeError, ValueError):
        return None
    return v if v == v else None


def server_values(raw):
    """The trend fields of one snapshot (column m, or the full JSON of old rows)."""
    if not raw:
        return {}
    try:
        d = json.loads(raw)
    except ValueError:
        return {}
    out = {}
    for k in SERVER_FIELDS:
        v = _num(d.get(k))
        if v is not None:
            out[k] = v
    for k, x in d.items():                                # 2.51: 数据库指标（trend_metrics 写入的 i.<标识>）
        if k.startswith("i.") and isinstance(x, (int, float)) and not isinstance(x, bool):
            out[k] = float(x)
    if "disk_max" not in out and d.get("disks"):
        try:
            out["disk_max"] = max(float(str(x.get("pct", "")).rstrip("%")) for x in d["disks"] if x.get("pct") not in (None, ""))
        except (ValueError, TypeError, AttributeError):
            pass
    return out


# ------------------------------------------------------------------ raw readers
def _raw_servers(conn, ids, start, end):
    """Yield (obj, ts, ok, values) from the snapshots of the given servers."""
    for sid in ids:
        for r in conn.execute("SELECT ts, ok, m, CASE WHEN m IS NULL THEN data END AS data FROM snapshots "
                              "WHERE server_id=? AND ts>=? AND ts<? ORDER BY ts", (sid, start, end)):
            yield sid, r["ts"], r["ok"], server_values(r["m"] or r["data"]) if r["ok"] else {}


def _raw_sites(conn, ids, start, end):
    for sid in ids:
        for r in conn.execute("SELECT ts, ok, ms FROM site_checks WHERE site_id=? AND ts>=? AND ts<? ORDER BY ts",
                              (int(sid), start, end)):
            yield str(sid), r["ts"], r["ok"], ({"ms": float(r["ms"])} if r["ok"] and r["ms"] is not None else {})


def _raw(conn, kind, ids, start, end):
    return _raw_servers(conn, ids, start, end) if kind == "s" else _raw_sites(conn, ids, start, end)


def _stored(conn, kind, res, ids, start, end):
    """Yield (obj, ts, n, ok, v) of stored summaries."""
    for oid in ids:
        for r in conn.execute("SELECT ts, n, ok, v FROM rollups WHERE kind=? AND res=? AND obj=? AND ts>=? AND ts<? "
                              "ORDER BY ts", (kind, res, str(oid), start, end)):
            try:
                v = json.loads(r["v"])
            except ValueError:
                v = {}
            yield str(oid), r["ts"], r["n"], r["ok"], v


# ------------------------------------------------------------------ building
def _objects(conn, kind):
    if kind == "s":
        ids = [r[0] for r in conn.execute("SELECT id FROM servers")]
    else:
        ids = [str(r[0]) for r in conn.execute("SELECT id FROM sites")]
    return ids


def _first_raw(conn):
    a = conn.execute("SELECT MIN(ts) FROM snapshots").fetchone()[0]
    try:
        b = conn.execute("SELECT MIN(ts) FROM site_checks").fetchone()[0]
    except Exception:
        b = None
    vals = [x for x in (a, b) if x]
    return min(vals) if vals else None


def _write(conn, kind, res, buckets):
    rows = [(kind, obj, res, ts, a.n, a.ok, json.dumps(a.values(), separators=(",", ":")))
            for (obj, ts), a in buckets.items() if a.n]
    if rows:
        conn.executemany("INSERT OR REPLACE INTO rollups(kind, obj, res, ts, n, ok, v) VALUES(?,?,?,?,?,?,?)", rows)
    return len(rows)


def build_hours(conn, now, max_days=BACKFILL_DAYS):
    """Summarise complete hours since the last run (or since the oldest snapshot). Returns rows written."""
    upto = int(mdb.get_meta(conn, "rollup_h") or 0)
    if not upto:
        first = _first_raw(conn)
        if not first:
            return 0
        upto = first - first % HOUR
    stop = min((int(now) - SETTLE) // HOUR * HOUR, upto + max_days * DAY)
    written = 0
    t = upto
    while t < stop:                                       # a week at a time keeps memory small
        end = min(t + 7 * DAY, stop)
        for kind in ("s", "w"):
            buckets = {}
            for obj, ts, ok, vals in _raw(conn, kind, _objects(conn, kind), t, end):
                k = (obj, ts - ts % HOUR)
                a = buckets.get(k)
                if a is None:
                    a = buckets[k] = Acc()
                a.add_sample(ok, vals)
            written += _write(conn, kind, HOUR, buckets)
        t = end
        mdb.set_meta(conn, "rollup_h", str(t))
        conn.commit()
    return written


def build_days(conn, now):
    """Summarise local days whose hours are all done. Returns rows written."""
    h = int(mdb.get_meta(conn, "rollup_h") or 0)
    if not h:
        return 0
    upto = int(mdb.get_meta(conn, "rollup_d") or 0)
    if not upto:
        r = conn.execute("SELECT MIN(ts) FROM rollups WHERE res=?", (HOUR,)).fetchone()[0]
        if not r:
            return 0
        upto = day_start(r)
    written = 0
    d = upto
    while next_day(d) <= h:
        end = d
        for _ in range(31):                                 # a month at a time
            if next_day(end) > h:
                break
            end = next_day(end)
        for kind in ("s", "w"):
            buckets = {}
            for r in conn.execute("SELECT obj, ts, n, ok, v FROM rollups WHERE kind=? AND res=? AND ts>=? AND ts<?",
                                  (kind, HOUR, d, end)):
                k = (r["obj"], day_start(r["ts"]))
                a = buckets.get(k)
                if a is None:
                    a = buckets[k] = Acc()
                try:
                    a.add_summary(r["n"], r["ok"], json.loads(r["v"]))
                except ValueError:
                    pass
            written += _write(conn, kind, DAY, buckets)
        d = end
        mdb.set_meta(conn, "rollup_d", str(d))
        conn.commit()
    return written


def run(conn, now, cfg):
    """Called by storage.run (hourly). Builds summaries and drops the expired ones."""
    ensure_schema(conn)
    out = {"hours": build_hours(conn, now), "days": build_days(conn, now)}
    out["purged"] = conn.execute("DELETE FROM rollups WHERE res=? AND ts<?",
                                 (HOUR, now - cfg["hourly_days"] * DAY)).rowcount
    out["purged"] += conn.execute("DELETE FROM rollups WHERE res=? AND ts<?",
                                  (DAY, now - cfg["daily_years"] * 366 * DAY)).rowcount
    conn.commit()
    return out


def forget(conn, kind, obj):
    """A deleted server / site takes its summaries with it."""
    conn.execute("DELETE FROM rollups WHERE kind=? AND obj=?", (kind, str(obj)))


# ------------------------------------------------------------------ reading
def pick_res(start, end, now, cfg):
    """Resolution for a span: raw for up to 3 days, 10 minutes up to 2 weeks, hours up to ~3 months, then days.
    Falls back to coarser data when the finer kind is no longer kept for the start of the span."""
    span = max(1, end - start)
    res = 0 if span <= 3 * DAY + HOUR else 600 if span <= 14 * DAY else HOUR if span <= 92 * DAY else DAY
    if res < HOUR and start < now - cfg["snapshot_days"] * DAY:
        res = HOUR
    if res == HOUR and start < now - cfg["hourly_days"] * DAY:
        res = DAY
    return res


def _collect(conn, kind, ids, start, end, res):
    """{(obj, bucket_ts): Acc} for the span at the resolution. Whole days come from the daily summaries, whole hours
    from the hourly ones, and the ragged edges (and whatever is not summarised yet) from the finer data."""
    bf = bucket_fn(res)
    out = {}
    h_upto = int(mdb.get_meta(conn, "rollup_h") or 0)
    d_upto = int(mdb.get_meta(conn, "rollup_d") or 0)

    def acc(obj, ts):
        k = (obj, bf(ts))
        a = out.get(k)
        if a is None:
            a = out[k] = Acc()
        return a

    def raw(a, b):
        if a < b:
            for obj, ts, ok, vals in _raw(conn, kind, ids, a, b):
                acc(obj, ts).add_sample(ok, vals)

    def hours(a, b):
        if a >= b:
            return
        ha = a if a % HOUR == 0 else a - a % HOUR + HOUR
        hb = min(b - b % HOUR, h_upto)
        if res < HOUR or ha >= hb:
            raw(a, b)
            return
        raw(a, ha)
        for obj, ts, n, ok, v in _stored(conn, kind, HOUR, ids, ha, hb):
            acc(obj, ts).add_summary(n, ok, v)
        raw(hb, b)

    def days(a, b):
        da = a if day_start(a) == a else next_day(a)
        db = min(day_start(b), d_upto)
        if res < DAY or da >= db:
            hours(a, b)
            return
        hours(a, da)
        for obj, ts, n, ok, v in _stored(conn, kind, DAY, ids, da, db):
            acc(obj, ts).add_summary(n, ok, v)
        hours(db, b)

    days(start, end)
    return out


def series(conn, kind, obj, start, end, now, cfg, res=None):
    """Points for one server / site. Raw resolution returns the samples themselves."""
    if res is None:
        res = pick_res(start, end, now, cfg)
    pts = []
    if res == 0:
        for _obj, ts, ok, vals in _raw(conn, kind, [obj], start, end):
            p = {"ts": ts, "ok": 1 if ok else 0}
            p.update(vals)
            pts.append(p)
        return {"res": 0, "points": pts}
    for (_obj, ts), a in sorted(_collect(conn, kind, [str(obj)], start, end, res).items(), key=lambda x: x[0][1]):
        p = {"ts": ts, "n": a.n, "av": round(100.0 * a.ok / a.n, 2) if a.n else None, "ok": 1 if a.ok else 0, "mx": {}}
        for k, (avg, peak) in a.values().items():
            p[k] = avg
            p["mx"][k] = peak
        pts.append(p)
    return {"res": res, "points": pts}


def summary_raw(conn, kind, ids, start, end, now, cfg):
    """2.52: per object over the whole span plus {(local midnight, object): [samples, successful]} from the same buckets.
    The scale lines cache this once for all objects and filter it per user (analysis.summarize(source=...))."""
    # 2.52: totals per object and per day only, so whole days come from the daily summaries (the edges from the hourly
    # ones and the raw samples, as in _collect) - the same numbers with far fewer rows read.
    per, pday = {}, {}
    for (obj, _ts), a in _collect(conn, kind, [str(i) for i in ids], start, end, DAY).items():
        t = per.get(obj)
        if t is None:
            t = per[obj] = Acc()
        t.add_summary(a.n, a.ok, a.values())
        c = pday.setdefault((_ts, obj), [0, 0])
        c[0] += a.n
        c[1] += a.ok
    out = {}
    for obj, a in per.items():
        out[obj] = {"n": a.n, "ok": a.ok, "av": round(100.0 * a.ok / a.n, 3) if a.n else None, "v": a.values()}
    return out, pday


def add_days(days, pday, objs=None):
    """2.52: fold summary_raw's per-object day counts into {local midnight: [samples, successful, objects with failures]}."""
    for (d, obj), (n, ok) in pday.items():
        if objs is not None and obj not in objs:
            continue
        c = days.setdefault(d, [0, 0, 0])
        c[0] += n
        c[1] += ok
        c[2] += 1 if ok < n else 0


def summary(conn, kind, ids, start, end, now, cfg, days=None):
    """Per object over the whole span: availability, average and peak per field.
    days (2.52): a dict to fill with {local midnight: [samples, successful, objects with failures]} from the same buckets."""
    out, pday = summary_raw(conn, kind, ids, start, end, now, cfg)
    if days is not None:
        add_days(days, pday)
    return out


def oldest(conn):
    vals = []
    for q in ("SELECT MIN(ts) FROM rollups", "SELECT MIN(ts) FROM snapshots"):
        try:
            v = conn.execute(q).fetchone()[0]
        except Exception:
            v = None
        if v:
            vals.append(v)
    return min(vals) if vals else None
