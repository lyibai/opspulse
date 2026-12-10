#!/usr/bin/env python3
"""Stand-in for Nmap in tests: prints XML with ports 22, 6379 and 8443 open for any target."""
import sys
if "--version" in sys.argv:
    print("Nmap version 7.95 ( https://nmap.org )")
    sys.exit(0)
assert "-Pn" in sys.argv and "--top-ports" in sys.argv and "-oX" in sys.argv
ip = sys.argv[-1]
print('<?xml version="1.0"?><nmaprun><host><address addr="%s" addrtype="ipv4"/><ports>' % ip
      + "".join('<port protocol="tcp" portid="%d"><state state="open" reason="syn-ack"/><service name="x"/></port>' % p
                for p in (22, 6379, 8443)) + "</ports></host></nmaprun>")
