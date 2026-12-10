#!/usr/bin/env python3
"""Stand-in for oscap in tests: 'info --profiles DS' and 'xccdf eval --profile P --results-arf F DS' (writes a small ARF).
Fails if asked to remediate."""
import sys
a = sys.argv[1:]
if "--remediate" in a:
    sys.exit(9)
if a[:2] == ["info", "--profiles"]:
    print("xccdf_org.ssgproject.content_profile_cis_level1_server:CIS Level 1\nxccdf_org.ssgproject.content_profile_standard:Standard")
    sys.exit(0)
if a[:2] == ["xccdf", "eval"]:
    out = a[a.index("--results-arf") + 1]
    prof = a[a.index("--profile") + 1]
    x = "http://checklists.nist.gov/xccdf/1.2"
    rules = [("sshd_disable_root_login", "Disable SSH Root Login", "high", "fail"),
             ("accounts_password_minlen", "Set Password Minimum Length", "medium", "fail"),
             ("audit_rules_time", "Record Events that Modify Time", "medium", "fail"),
             ("package_aide_installed", "Install AIDE", "low", "fail"),
             ("service_auditd_enabled", "Enable auditd Service", "high", "pass")]
    pre = "xccdf_org.ssgproject.content_rule_"
    open(out, "w").write('<?xml version="1.0"?><arf:asset-report-collection xmlns:arf="urn:oasis:names:tc:dlm:xmlns:asset-report-collection:1.1" xmlns:x="%s"><x:Benchmark>%s</x:Benchmark><x:TestResult><x:profile idref="%s"/>%s<x:score>61.5</x:score></x:TestResult></arf:asset-report-collection>' % (
        x, "".join('<x:Rule id="%s%s" severity="%s"><x:title>%s</x:title></x:Rule>' % (pre, r, s, t) for r, t, s, _ in rules), prof,
        "".join('<x:rule-result idref="%s%s" severity="%s"><x:result>%s</x:result></x:rule-result>' % (pre, r, s, res) for r, _, s, res in rules)))
    sys.exit(2)                       # oscap exits 2 when some rules fail
sys.exit(1)
