# -*- coding: utf-8 -*-
"""Cloud resource monitoring: adapters for Alibaba Cloud, Tencent Cloud, Baidu AI Cloud, Volcengine, AWS, Azure,
Oracle Cloud and a template-driven generic adapter (private clouds / other providers)."""
from .base import CloudError, valid_ref, scrub  # noqa: F401
from .templates import BUILTIN, PROVIDERS, CRED_FIELDS, CRED_FIELDS_EN, CRED_SPEC, SCHEMA  # noqa: F401
from .providers import ADAPTERS, Demo

WRITE_ACTIONS = ("start", "stop", "reboot")
HIGH_RISK = ("stop", "reboot")


def make(account, template=None):
    """Adapter for an account dict {id, provider, cred_ref, regions, endpoint}."""
    prov = account.get("provider")
    tpl = template or BUILTIN.get(prov) or {}
    if str(account.get("cred_ref") or "") == "demo:":
        return Demo(account, tpl)
    cls = ADAPTERS.get(prov)
    if not cls:
        raise CloudError("不支持的云厂商：%s" % prov)
    return cls(account, tpl)
