"""fo_young.py 121|122 [CALLS]: calls younger than about a second when the active node is powered off (the replication delay is about a second, so
some may be lost: the standby is meant to alarm with the count it could not restore). Places the calls, kills the active node the moment the last one
answers, and 23 s later says how many are still connected with media flowing. Run it as the lab user (OSBC_LAB_USER) with the callgen port-forward up."""
import concurrent.futures as cf
import json
import os
import subprocess
import sys
import time
import urllib.request

if len(sys.argv) < 2 or sys.argv[1] not in ("121", "122"):
    sys.exit("usage: fo_young.py 121|122 [CALLS]")
active = int(sys.argv[1])
N = int(sys.argv[2]) if len(sys.argv) > 2 else 3
USER = os.environ.get("OSBC_LAB_USER", "root")


def req(method, path, body=None):
    r = urllib.request.Request(f"http://localhost:13100{path}", method=method, data=json.dumps(body).encode() if body is not None else None, headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=30) as f:
            return json.load(f)
    except (OSError, ValueError) as e:  # a refused connection, a timeout, a body that is not JSON
        return {"_err": str(e)}


def ssh(h, c):
    return subprocess.run(["ssh", "-o", "ConnectTimeout=5", f"{USER}@172.0.0.{h}", c], capture_output=True, text=True, timeout=90, check=False).stdout


body = {"requestUri": "sip:5550101@172.0.0.120:5060", "callingNumber": "5550100", "media": {"enabled": True, "loop": True}}
ids = []
try:
    with cf.ThreadPoolExecutor(N) as ex:
        calls = list(ex.map(lambda _: req("POST", "/api/v1/calls", body), range(N)))
    t_up = time.time()
    ids = [c.get("id") for c in calls if c.get("id")]
    print("placed", len(ids), "of", N)
    ssh(active, "sudo podman kill node >/dev/null 2>&1")
    print(f"killed active {active} {time.time() - t_up:.2f} s after the last call answered")
    time.sleep(23)
    ok, states = 0, {}
    mid = {i: req("GET", f"/api/v1/calls/{i}") for i in ids}
    time.sleep(3)
    for i, g in mid.items():
        g2 = req("GET", f"/api/v1/calls/{i}")
        grew = ((g2.get("rtp") or {}).get("rxPackets") or 0) > ((g.get("rtp") or {}).get("rxPackets") or 0)
        states[g2.get("state")] = states.get(g2.get("state"), 0) + 1
        if g2.get("state") == "connected" and grew:
            ok += 1
    print("after 26 s: calls connected with media still flowing:", ok, "of", len(ids), states)
finally:
    for i in ids:
        req("DELETE", f"/api/v1/calls/{i}")
