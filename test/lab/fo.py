#!/usr/bin/env python3
"""fo.py MODE: place a call through the VIP, then take the active node away (MODE kill = power off, stop = planned stop), and print the media gap at the caller."""
import json
import os
import subprocess
import sys
import time
import urllib.request

# OSBC_LAB_USER must name a user that may sudo on the VMs (the default root is only for a lab that allows it)
mode = sys.argv[1]
active = int(sys.argv[2]) if len(sys.argv) > 2 else 121
if mode not in ("kill", "stop") or active not in (121, 122): sys.exit("usage: fo.py kill|stop [121|122]")
standby = 243 - active
A = "http://localhost:13100"
def req(method, path, body=None, port=13100):
    r = urllib.request.Request(f"http://localhost:{port}{path}", method=method, data=json.dumps(body).encode() if body is not None else None, headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=20) as f: return json.load(f)
    except Exception as e:
        return {"_err": str(e)}
def ssh(host, cmd): return subprocess.run(["ssh", "-o", "ConnectTimeout=5", f"{os.environ.get('OSBC_LAB_USER', 'root')}@172.0.0.{host}", cmd], capture_output=True, text=True, timeout=60)
c = req("POST", "/api/v1/calls", {"requestUri": "sip:5550101@172.0.0.120:5060", "callingNumber": "5550100", "media": {"enabled": True, "loop": True}})
cid = c.get("id"); print("placed", cid, c.get("state"), c.get("error"))
if not cid: sys.exit("no call was placed: " + str(c))
try:
    time.sleep(5)
    g = req("GET", f"/api/v1/calls/{cid}"); print("before:", g.get("state"), g.get("rtp"))
    dl = ssh(standby, "sudo podman exec node kamcmd dlg.stats_active 2>&1 | head -5; sudo podman exec node sh -c \"valkey-cli -n 1 dbsize\"")
    print("standby has:", dl.stdout.strip().replace("\n", " | "), dl.stderr.strip()[:100])
    t0 = time.time(); samples = []
    import threading


    def sample():
        while time.time() - t0 < 60:
            g = req("GET", f"/api/v1/calls/{cid}")
            r = g.get("rtp") or {}
            samples.append((time.time() - t0, g.get("state"), r.get("rxPackets"), r.get("txPackets")))
            time.sleep(0.1)
    th = threading.Thread(target=sample); th.start()
    time.sleep(2)
    tk = time.time() - t0
    if mode == "kill": ssh(active, "sudo podman kill node >/dev/null 2>&1")
    else: ssh(active, "sudo podman exec node systemctl stop osbc-ha >/dev/null 2>&1")
    print(f"active node taken away at t={tk:.1f}s ({mode})")
    th.join()
    # the gap: the longest time between two growths of the caller's received count
    lastrx = None; lastt = None; best = (0.0, 0.0, 0.0)
    for t, st, rx, tx in samples:
        if rx is None: continue
        if lastrx is None: lastrx, lastt = rx, t; continue
        if rx > lastrx:
            if t - lastt > best[0]: best = (t - lastt, lastt, t)
            lastrx, lastt = rx, t
    if samples and lastt is not None and samples[-1][0] - lastt > best[0]: best = (samples[-1][0] - lastt, lastt, samples[-1][0])
    print("longest rx stall: %.2fs between t=%.1f and t=%.1f" % best)
    print("last sample:", samples[-1] if samples else None)
    g = req("GET", f"/api/v1/calls/{cid}"); print("after:", g.get("state"), g.get("rtp"))
finally:
    h = req("DELETE", f"/api/v1/calls/{cid}"); print("hangup:", h.get("state"), h.get("error"))
