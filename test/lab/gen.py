#!/usr/bin/env python3
"""gen.py OUTDIR: the configurations of the lab (see docs/TESTING.md, "The lab run"): solo1/solo2 (one SBC each, no HA) and ha1/ha2 (the pair)."""
import json
import sys

out = sys.argv[1].rstrip("/") + "/"
trunks = [{"name": n, "host": h, "port": 5060, "transport": "udp"} for n, h in (("callgen-a", "172.0.0.90"), ("callgen-b", "172.0.0.91"), ("callgen-c", "172.0.0.92"))]
for t in trunks:  # a pod's SIP leaves the cluster from its node's address: the VIP and the worker nodes are the sources
    t["sources"] = [t["host"], "172.0.0.130", "172.0.0.131", "172.0.0.132"]
    t["media_from_sip_addresses"] = True  # the pods' audio leaves from the same addresses; a commit needs the statement
routes = [{"name": "to-b", "prefix": "5", "trunk": "callgen-b"}, {"name": "to-a", "prefix": "6", "trunk": "callgen-a"}]
for n in (1, 2):
    me = f"172.0.0.{122 + n}"
    solo = {"listen": {"address": me, "udp_port": 5060, "tcp_port": 5060}, "rtpengine": {"socket": "udp:127.0.0.1:22222", "media_addresses": [me]}, "trunks": trunks, "routes": routes}
    with open(out + f"solo{n}.json", "w") as f:
        json.dump(solo, f, indent=1)
    ha = dict(solo)
    ha["listen"] = {"address": "172.0.0.120", "udp_port": 5060, "tcp_port": 5060}
    ha["rtpengine"] = {"socket": "udp:127.0.0.1:22222", "media_addresses": ["172.0.0.120"]}
    ha["interfaces"] = [
        {"name": "eth0", "kind": "ethernet", "role": "service", "addresses": [me + "/16"], "gateway": "172.0.0.1", "default_route": True},
        {"name": "mg0", "kind": "ethernet", "role": "management", "addresses": [f"10.99.2.{n}/24"], "allowed_sources": ["10.99.2.0/24"]},
        {"name": "ha0", "kind": "ethernet", "role": "ha", "addresses": [f"10.99.1.{n}/24"]}]
    ha["ha"] = {"node_id": n, "link": {"local": f"10.99.1.{n}", "peer": f"10.99.1.{3 - n}"}, "second": {"local": f"10.99.2.{n}", "peer": f"10.99.2.{3 - n}"},
                "vips": ["172.0.0.120/16"], "gateway": "172.0.0.1", "on_fence_failure": "promote"}  # lab only: there is no BMC to fence with; a site that has one keeps the default "hold"
    with open(out + f"ha{n}.json", "w") as f:
        json.dump(ha, f, indent=1)
