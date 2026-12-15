"""Copy the monitored objects of one platform to another (v2.17): groups, custom templates, servers / devices,
websites and alert thresholds.

  export_config(conn)                     -> JSON-able dict (no secrets: SNMP communities and device passwords are
                                             left out and listed in "secrets_removed")
  import_config(conn, data, options)      -> report; options:
        apply        False = preview only (nothing is written)
        update       True  = objects that already exist (same server id / same website URL) are updated
        local_map    {server_id: {"host", "port", "user"}}: servers that are "this machine" on the source become SSH
                     servers here (without a mapping they are skipped)
        skip         [server_id, ...] not to import
        thresholds   True = also copy the global default thresholds

The import never deletes anything and never touches accounts, notification channels, AI settings or keys: re-running
it later brings over new / changed objects only. Each target server still has to trust this platform's monitoring
public key (see the report's "keys" list).
"""
import json
import time

import monitor_db as mdb
import vault

FORMAT = "opspulse-config"


def _group_paths(conn):
    import groups as grp
    return grp.paths(grp.list_groups(conn))


def export_config(conn):
    import alerts
    paths = _group_paths(conn)
    removed = []
    servers = []
    for s in mdb.list_servers(conn):
        sn = mdb.snmp_of(s)
        if sn.get("community"):
            sn["community"] = ""
            removed.append({"id": s["id"], "what": "SNMP 团体字"})
        if isinstance(sn.get("auth"), dict) and sn["auth"].get("password"):
            sn["auth"] = dict(sn["auth"], password="")
            removed.append({"id": s["id"], "what": "设备账号密码"})
        servers.append({"id": s["id"], "name": s["name"], "conn_type": s["conn_type"], "host": s["host"], "port": s["port"],
                        "user": s["user"], "jump": s["jump"], "enabled": bool(s["enabled"]), "notify": bool(s["notify"]),
                        "sort": s["sort"], "note": s["note"], "snmp": sn if s.get("snmp") else None,
                        "watch": mdb.watch_of(s), "group": paths.get(s.get("group_id")) or "",
                        "parent": s.get("parent") or ""})
    sites = [{"name": r["name"], "url": r["url"], "enabled": bool(r["enabled"]), "notify": bool(r["notify"]),
              "cert_warn": r["cert_warn"], "cert_crit": r["cert_crit"], "keyword": r["keyword"], "sort": r["sort"],
              "group": paths.get(r["group_id"]) or ""}
             for r in conn.execute("SELECT * FROM sites ORDER BY sort, id")]
    templates = [{k: t[k] for k in ("id", "name", "descr", "items")} for t in mdb.list_templates(conn) if not t["builtin"]]
    cfg, _ = alerts.load_settings(conn)
    groups = sorted({p for p in paths.values()}, key=lambda p: (p.count(" / "), p))
    return {"format": FORMAT, "version": 1, "source_version": mdb.VERSION, "exported_at": int(time.time()),
            "groups": groups, "templates": templates, "servers": servers, "sites": sites,
            "thresholds": {"defaults": cfg["defaults"], "overrides": cfg.get("overrides") or {}},
            "secrets_removed": removed}


def _ensure_group(conn, path, report, apply):
    """Group id for "A / B / C", creating missing levels."""
    if not path:
        return None
    import groups as grp
    parent = None
    for name in [x.strip() for x in path.split(" / ") if x.strip()]:
        row = conn.execute("SELECT id FROM groups WHERE name=? AND " + ("parent_id IS NULL" if parent is None else "parent_id=?"),
                           (name,) if parent is None else (name, parent)).fetchone()
        if row:
            parent = row["id"]
            continue
        grp.clean_group(conn, {"name": name, "parent_id": parent})
        now = int(time.time())
        cur = conn.execute("INSERT INTO groups(name, parent_id, note, created_at, updated_at) VALUES(?,?,?,?,?)",
                           (name, parent, "导入", now, now))
        parent = cur.lastrowid
        report["groups_created"].append(path)
    return parent


def import_config(conn, data, options=None):
    """Upsert everything from an export. Raises mdb.ValidationError on a malformed file."""
    import alerts
    import sites as sitesmod
    o = dict(options or {})
    apply, update = bool(o.get("apply")), bool(o.get("update", True))
    local_map, skip = o.get("local_map") or {}, set(o.get("skip") or [])
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise mdb.ValidationError("不是本平台导出的配置文件")
    rep = {"applied": apply, "groups_created": [], "templates": {"created": [], "updated": [], "skipped": []},
           "servers": {"created": [], "updated": [], "unchanged": [], "skipped": []},
           "sites": {"created": [], "updated": [], "unchanged": []}, "thresholds": [], "need_secret": [], "errors": [], "keys": []}
    now = int(time.time())
    conn.execute("BEGIN")
    try:
        # templates first (servers may reference them)
        for t in data.get("templates") or []:
            try:
                ct = mdb.clean_template(t)
            except mdb.ValidationError as e:
                rep["errors"].append("模板 %s：%s" % (t.get("id"), e))
                continue
            old = mdb.get_template(conn, ct["id"])
            items = json.dumps(ct["items"], ensure_ascii=False)
            if old and (old["builtin"] or not update):
                rep["templates"]["skipped"].append(ct["id"])
            elif old:
                conn.execute("UPDATE templates SET name=?, descr=?, items=?, updated_at=? WHERE id=?",
                             (ct["name"], ct["descr"], items, now, ct["id"]))
                rep["templates"]["updated"].append(ct["id"])
            else:
                conn.execute("INSERT INTO templates(id,name,descr,items,builtin,created_by,created_at,updated_at) "
                             "VALUES(?,?,?,?,0,'import',?,?)", (ct["id"], ct["name"], ct["descr"], items, now, now))
                rep["templates"]["created"].append(ct["id"])
        # servers
        removed = {(x.get("id"), x.get("what")) for x in data.get("secrets_removed") or []}
        sort_base = (conn.execute("SELECT MAX(sort) FROM servers").fetchone()[0] or 0)
        imported_ids = set()
        for s in data.get("servers") or []:
            sid = str(s.get("id") or "")
            if sid in skip:
                rep["servers"]["skipped"].append({"id": sid, "why": "按要求跳过"})
                continue
            d = dict(s)
            if d.get("conn_type") == "local":
                m = local_map.get(sid)
                if not m:
                    rep["servers"]["skipped"].append({"id": sid, "why": "在源平台是“本机”，需要提供它的地址（local_map）"})
                    continue
                d.update(conn_type="ssh", host=m.get("host"), port=m.get("port") or 22, user=m.get("user") or "root")
            secret_missing = False
            sn = d.get("snmp") or {}
            if d.get("conn_type") == "snmp" or (d.get("conn_type") == "device" and sn.get("snmp_on")):
                if not sn.get("community"):
                    sn = dict(sn, community="placeholder-to-validate")
                    secret_missing = True
            d["snmp"] = sn
            try:
                cs = mdb.clean_server(d)
            except mdb.ValidationError as e:
                rep["errors"].append("服务器 %s：%s" % (sid, e))
                continue
            if secret_missing:
                v = json.loads(cs["snmp"])
                v["community"] = ""
                cs["snmp"] = json.dumps(v)
                cs["enabled"] = 0
                rep["need_secret"].append({"id": sid, "what": "SNMP 团体字（已导入为停用，补填后启用）"})
            if (sid, "设备账号密码") in removed:
                rep["need_secret"].append({"id": sid, "what": "设备账号密码"})
            gid = _ensure_group(conn, d.get("group") or "", rep, apply)
            watch = json.dumps(d.get("watch") or {"services": [], "containers": []}, ensure_ascii=False)
            old = mdb.get_server(conn, sid)
            fields = (cs["name"], cs["conn_type"], cs["host"], cs["port"], cs["user"], cs["jump"], cs["enabled"], cs["note"],
                      cs["notify"], cs["snmp"], gid, watch)
            if old:
                cur = (old["name"], old["conn_type"], old["host"], old["port"], old["user"], old["jump"], old["enabled"],
                       old["note"], old["notify"], old["snmp"] or "", old.get("group_id"), old.get("watch") or "")
                if old["conn_type"] == "local" and cs["conn_type"] != "local":
                    rep["servers"]["skipped"].append({"id": sid, "why": "这里的同名 ID 是本机，未覆盖"})
                    continue
                same_snmp = mdb.snmp_of({"snmp": cur[9]}) == mdb.snmp_of({"snmp": fields[9]})     # sealed values differ per save
                if not update or (cur[:9] + cur[10:] == fields[:9] + fields[10:] and same_snmp):
                    rep["servers"]["unchanged"].append(sid)
                else:
                    if cs["snmp"] and secret_missing:       # keep a community already entered here
                        ov = mdb.snmp_of(old)
                        if ov.get("community"):
                            v = json.loads(cs["snmp"])
                            v["community"] = vault.seal(ov["community"])
                            cs["snmp"] = json.dumps(v)
                            fields = fields[:6] + (old["enabled"],) + fields[7:9] + (cs["snmp"],) + fields[10:]
                            rep["need_secret"] = [x for x in rep["need_secret"] if x["id"] != sid]
                    conn.execute("UPDATE servers SET name=?,conn_type=?,host=?,port=?,user=?,jump=?,enabled=?,note=?,notify=?,"
                                 "snmp=?,group_id=?,watch=?,updated_at=? WHERE id=?", fields + (now, sid))
                    rep["servers"]["updated"].append(sid)
            else:
                if cs["enabled"]:
                    import licensing
                    ok, msg = licensing.can_add(conn)
                    if not ok:
                        rep["servers"]["skipped"].append({"id": sid, "why": "超出许可证允许的监控数量"})
                        continue
                sort_base += 10
                conn.execute("INSERT INTO servers(id,name,conn_type,host,port,user,jump,enabled,sort,note,created_at,updated_at,"
                             "notify,snmp,group_id,watch) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (sid, cs["name"], cs["conn_type"], cs["host"], cs["port"], cs["user"], cs["jump"], cs["enabled"],
                              sort_base, cs["note"], now, now, cs["notify"], cs["snmp"], gid, watch))
                rep["servers"]["created"].append(sid)
            imported_ids.add(sid)
            if cs["conn_type"] in ("ssh", "windows"):
                rep["keys"].append({"id": sid, "name": cs["name"], "target": "%s@%s:%s" % (cs["user"], cs["host"], cs["port"]),
                                    "jump": cs["jump"], "type": cs["conn_type"]})
        if apply:                                   # 1.7.0: upstream objects, once every object exists
            for d in data.get("servers") or []:
                sid = str(d.get("id") or "")
                if sid in imported_ids and "parent" in d:
                    try:
                        conn.execute("UPDATE servers SET parent=? WHERE id=?",
                                     (mdb.check_parent(conn, sid, str(d.get("parent") or "")[:64]), sid))
                    except mdb.ValidationError:
                        rep["servers"]["skipped"].append({"id": sid, "why": "上游设备无效，未设置"})
        # websites (matched by URL)
        for st in data.get("sites") or []:
            try:
                c = sitesmod.clean_site(st)
            except mdb.ValidationError as e:
                rep["errors"].append("网站 %s：%s" % (st.get("url"), e))
                continue
            gid = _ensure_group(conn, st.get("group") or "", rep, apply)
            row = conn.execute("SELECT * FROM sites WHERE url=?", (c["url"],)).fetchone()
            vals = (c["name"], c["enabled"], c["notify"], c["cert_warn"], c["cert_crit"], c["keyword"], gid)
            if row:
                if update and (row["name"], row["enabled"], row["notify"], row["cert_warn"], row["cert_crit"], row["keyword"],
                               row["group_id"]) != vals:
                    conn.execute("UPDATE sites SET name=?,enabled=?,notify=?,cert_warn=?,cert_crit=?,keyword=?,group_id=?,"
                                 "updated_at=? WHERE id=?", vals + (now, row["id"]))
                    rep["sites"]["updated"].append(c["url"])
                else:
                    rep["sites"]["unchanged"].append(c["url"])
            else:
                if conn.execute("SELECT COUNT(*) FROM sites").fetchone()[0] >= sitesmod.MAX_SITES:
                    rep["errors"].append("网站 %s：已达上限 %d 个" % (c["url"], sitesmod.MAX_SITES))
                    continue
                conn.execute("INSERT INTO sites(name,url,enabled,notify,cert_warn,cert_crit,keyword,created_at,updated_at,group_id) "
                             "VALUES(?,?,?,?,?,?,?,?,?,?)", (c["name"], c["url"], c["enabled"], c["notify"], c["cert_warn"],
                                                             c["cert_crit"], c["keyword"], now, now, gid))
                rep["sites"]["created"].append(c["url"])
        # thresholds: per-server overrides for imported servers; global defaults only on request
        th = data.get("thresholds") or {}
        cfg, _ = alerts.load_settings(conn)
        defaults, overrides = dict(cfg["defaults"]), dict(cfg.get("overrides") or {})
        if o.get("thresholds") and isinstance(th.get("defaults"), dict):
            defaults = alerts.clean_alert_block(th["defaults"])
            rep["thresholds"].append("全局默认阈值")
        for sid, ov in (th.get("overrides") or {}).items():
            if sid in imported_ids and isinstance(ov, dict):
                c = alerts.clean_alert_block(ov, partial=True)
                if c and overrides.get(sid) != c:
                    overrides[sid] = c
                    rep["thresholds"].append("%s 的单独阈值" % sid)
        if rep["thresholds"]:
            mdb.set_meta(conn, "alert_settings", json.dumps({"defaults": defaults, "overrides": overrides}))
        if apply:
            conn.execute("COMMIT")
            mdb.request_collect(conn)
        else:
            conn.execute("ROLLBACK")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return rep


def summary(rep):
    s, w = rep["servers"], rep["sites"]
    return ("服务器：新增 %d、更新 %d、无变化 %d、跳过 %d；网站：新增 %d、更新 %d、无变化 %d；模板：新增 %d、更新 %d；新建分组 %d；"
            "阈值 %d 项；需补填密钥 %d；错误 %d" % (
                len(s["created"]), len(s["updated"]), len(s["unchanged"]), len(s["skipped"]), len(w["created"]),
                len(w["updated"]), len(w["unchanged"]), len(rep["templates"]["created"]), len(rep["templates"]["updated"]),
                len(rep["groups_created"]), len(rep["thresholds"]), len(rep["need_secret"]), len(rep["errors"])))
