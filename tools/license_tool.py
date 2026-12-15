#!/usr/bin/env python3
"""OpsPulse licence tool (vendor side). Standard library only.

  keygen --out vendor-key.json        create a new RSA-2048 key pair. Keep the JSON file secret and offline.
                                      It prints the public modulus: put it into licensing.py (PUBLIC_N) and release a build;
                                      licences signed with the old key stop working on that build.
  issue  --key vendor-key.json --request OPREQ2-... --licensee "ACME Pty Ltd" --email it@acme.example
         --edition pro|enterprise --nodes 50 [--term subscription|perpetual] [--expires 2027-12-31]
         [--updates 2027-12-31] [--support 2027-12-31] [--id ACME-2026-001] [--out acme.lic]
                                      sign a v2 licence bound to the installation in the request code
                                      (--nodes 0 = unlimited; subscription needs --expires; perpetual gets --updates,
                                      default one year). Without --request a v1 (unbound) licence is signed — only
                                      for releases before 1.6.2.
  release-check --code OPREL2-... --request OPREQ2-...
                                      check that a release code came from the installation of that request
  revoke --key vendor-key.json --ids ID1,ID2 [--out revocations.txt]
                                      sign a revocation list (give the complete list every time)
  verify FILE                         check a licence against the public key built into this copy
"""
import datetime
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import licensing as lic  # noqa: E402

_SMALL = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]


def _probable_prime(n, rounds=40):
    if n < 2:
        return False
    for p in _SMALL:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _probable_prime(c):
            return c


def keygen(bits=2048):
    e = 65537
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e and (p * q).bit_length() == bits:
            return {"n": p * q, "e": e, "d": _inv(e, phi)}


def _inv(a, m):
    t, nt, r, nr = 0, 1, m, a
    while nr:
        q = r // nr
        t, nt = nt, t - q * nt
        r, nr = nr, r - q * nr
    return t % m


def _arg(argv, name, default=None):
    return argv[argv.index(name) + 1] if name in argv and argv.index(name) + 1 < len(argv) else default


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd = argv[0]
    if cmd == "keygen":
        out = _arg(argv, "--out", "vendor-key.json")
        if os.path.exists(out):
            sys.exit("%s 已存在，不会覆盖" % out)
        k = keygen()
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"type": "opspulse-vendor-key", "n": str(k["n"]), "e": k["e"], "d": str(k["d"])}, f)
        print("私钥已写入 %s（600）。公钥模数（放进 licensing.py 的 PUBLIC_N）：\n%d" % (out, k["n"]))
        return 0
    if cmd == "issue":
        key = json.load(open(_arg(argv, "--key", "vendor-key.json")))
        n, d = int(key["n"]), int(key["d"])
        if n != lic.PUBLIC_N:
            print("警告：这把私钥与当前程序内置的公钥不匹配，签出的许可证在本版本上无法通过校验。", file=sys.stderr)
        edition = _arg(argv, "--edition", "pro")
        if edition not in ("pro", "enterprise"):
            sys.exit("--edition 只能是 pro 或 enterprise")
        licensee = _arg(argv, "--licensee", "")
        if not licensee:
            sys.exit("请提供 --licensee")
        for k in ("--expires", "--support"):
            v = _arg(argv, k, "")
            if v:
                datetime.datetime.strptime(v, "%Y-%m-%d")
        payload = {"id": _arg(argv, "--id", "OP-" + datetime.date.today().strftime("%Y%m%d") + "-" + secrets.token_hex(3).upper()),
                   "licensee": licensee, "email": _arg(argv, "--email", ""), "edition": edition,
                   "max_nodes": int(_arg(argv, "--nodes", "0")), "issued": datetime.date.today().isoformat(),
                   "expires": _arg(argv, "--expires", ""), "support_until": _arg(argv, "--support", "")}
        req = _arg(argv, "--request")
        if req:
            r = lic.decode_code(req, "OPREQ2-")
            term = _arg(argv, "--term", "subscription" if payload["expires"] else "perpetual")
            if term not in ("subscription", "perpetual"):
                sys.exit("--term 只能是 subscription 或 perpetual")
            if term == "subscription" and not payload["expires"]:
                sys.exit("订阅许可证需要 --expires")
            upd = _arg(argv, "--updates", "")
            if term == "perpetual":
                payload["expires"] = ""
                if not upd:
                    t = datetime.date.today()
                    upd = t.replace(year=t.year + 1).isoformat() if not (t.month == 2 and t.day == 29) else t.replace(year=t.year + 1, day=28).isoformat()
            if upd:
                datetime.datetime.strptime(upd, "%Y-%m-%d")
            payload.update(v=2, install=r["install"], factors=r["factors"], term=term, updates_until=upd)
            text = lic.encode_v2(payload, n, d)
            print("激活请求：安装 %s，版本 %s，当前 %s 个监控对象；请登记 sh=%s 以便核对释放码" % (
                r["install"], r.get("version"), r.get("nodes"), r.get("sh")), file=sys.stderr)
        else:
            print("提示：没有 --request，签出的是旧版（未绑定）许可证，1.6.2 及以后版本也能用但不绑定服务器。", file=sys.stderr)
            text = lic.encode(payload, n, d)
        out = _arg(argv, "--out")
        if out:
            open(out, "w").write(text)
            print("已签发：%s（%s）" % (out, json.dumps(payload, ensure_ascii=False)))
        else:
            print(text, end="")
        return 0
    if cmd == "release-check":
        r = lic.decode_code(_arg(argv, "--request", ""), "OPREQ2-")
        try:
            rel = lic.verify_release(_arg(argv, "--code", ""), r["sh"], r["install"])
        except Exception as e:
            print("不通过：%s" % e)
            return 1
        print("通过：安装 %s 已于 %s 释放许可证 %s" % (rel["install"], rel.get("at"), rel.get("id")))
        return 0
    if cmd == "revoke":
        key = json.load(open(_arg(argv, "--key", "vendor-key.json")))
        ids = [x.strip() for x in (_arg(argv, "--ids", "") or "").split(",") if x.strip()]
        text = lic.encode_revocations(ids, int(key["n"]), int(key["d"]))
        out = _arg(argv, "--out")
        if out:
            open(out, "w").write(text)
            print("已签发吊销清单：%s（%d 个编号）" % (out, len(set(ids))))
        else:
            print(text, end="")
        return 0
    if cmd == "verify" and len(argv) > 1:
        try:
            p = lic.parse(open(argv[1]).read())
        except Exception as e:
            print("无效：%s" % e)
            return 1
        print("有效：" + json.dumps(p, ensure_ascii=False))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
