# -*- coding: utf-8 -*-
"""
1.7.0: short-lived result cache for the heavy read APIs (overview, history of every object, analysis summary).

Every console tab polls the same data; with hundreds or thousands of objects computing it once per request made the
web app the bottleneck. A result is computed once per key and shared until it expires; concurrent requests for the
same key wait for that one computation instead of starting their own ("single flight"). Results are cached for all
objects and filtered by the caller's permissions afterwards, so one entry serves every user.

bump() drops everything (called after configuration changes that alter what these APIs return).
Standard library only.
"""
import threading
import time

_lock = threading.Lock()
_store = {}          # key -> (expires, value)
_inflight = {}       # key -> threading.Event
_gen = [0]
STATS = {"hit": 0, "miss": 0}


def get(key, ttl, compute):
    while True:
        with _lock:
            now = time.time()
            hit = _store.get(key)
            if hit and hit[0] > now:
                STATS["hit"] += 1
                return hit[1]
            ev = _inflight.get(key)
            if ev is None:
                ev = _inflight[key] = threading.Event()
                gen = _gen[0]
                break
        ev.wait(120)                       # somebody else is computing this key; then read their result
    try:
        STATS["miss"] += 1
        value = compute()
        with _lock:
            if gen == _gen[0]:             # not invalidated while we were computing
                _store[key] = (time.time() + ttl, value)
                if len(_store) > 256:
                    for k in sorted(_store, key=lambda k: _store[k][0])[:64]:
                        _store.pop(k, None)
        return value
    finally:
        with _lock:
            _inflight.pop(key, None)
        ev.set()


def bump():
    with _lock:
        _gen[0] += 1
        _store.clear()
