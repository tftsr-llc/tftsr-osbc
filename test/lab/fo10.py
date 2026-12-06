import concurrent.futures as cf
import json
import subprocess
import sys
import time
import urllib.request

active = int(sys.argv[1])
if active not in (121, 122): sys.exit('usage: fo10.py 121|122 [CALLS]')
import os

USER = os.environ.get('OSBC_LAB_USER', 'root'); N = int(sys.argv[2]) if len(sys.argv) > 2 else 10
def req(method, path, body=None):
    r = urllib.request.Request(f"http://localhost:13100{path}", method=method, data=json.dumps(body).encode() if body is not None else None, headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=30) as f: return json.load(f)
    except Exception as e: return {"_err": str(e)}
def ssh(h, c): return subprocess.run(["ssh","-o","ConnectTimeout=5",f"{USER}@172.0.0.{h}",c],capture_output=True,text=True,timeout=90).stdout
body = {"requestUri": "sip:5550101@172.0.0.120:5060", "callingNumber": "5550100", "media": {"enabled": True, "loop": True}}
with cf.ThreadPoolExecutor(N) as ex: calls = list(ex.map(lambda _: req("POST", "/api/v1/calls", body), range(N)))
ids = [c.get("id") for c in calls]; print("placed", sum(1 for i in ids if i), "of", N)
time.sleep(6)
before = {i: (req("GET", f"/api/v1/calls/{i}").get("rtp") or {}).get("rxPackets") for i in ids if i}
print("standby dialogs:", ssh(243-active, "sudo podman exec node kamcmd dlg.stats_active | grep ongoing").strip())
ssh(active, "sudo podman kill node >/dev/null 2>&1"); t0 = time.time(); print("killed active", active)
time.sleep(20)
ok = 0; states = {}
mid = {i: req("GET", f"/api/v1/calls/{i}") for i in ids if i}
time.sleep(3)
for i, g in mid.items():
    g2 = req("GET", f"/api/v1/calls/{i}")
    grew = ((g2.get("rtp") or {}).get("rxPackets") or 0) > ((g.get("rtp") or {}).get("rxPackets") or 0)
    states[g2.get("state")] = states.get(g2.get("state"), 0) + 1
    if g2.get("state") == "connected" and grew: ok += 1
print("after 23 s: calls connected with media still flowing:", ok, "of", len(mid), states)
for i in ids:
    if i: req("DELETE", f"/api/v1/calls/{i}")
