#!/usr/bin/env python3
"""call.py PORT URI [SECONDS] [CALLING]: place a call from the callgen on localhost:PORT, hold it, print a summary, hang up."""
import json
import sys
import time
import urllib.request

port, uri = sys.argv[1], sys.argv[2]
hold = float(sys.argv[3]) if len(sys.argv) > 3 else 6
calling = sys.argv[4] if len(sys.argv) > 4 else "5550100"
def req(method, path, body=None):
    r = urllib.request.Request(f"http://localhost:{port}{path}", method=method, data=json.dumps(body).encode() if body is not None else None, headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=40) as f: return json.load(f)
    except urllib.error.HTTPError as e:
        return json.loads(e.read() or b"{}")
    except OSError as e:
        return {"_err": str(e)}
c = req("POST", "/api/v1/calls", {"requestUri": uri, "callingNumber": calling, "media": {"enabled": True, "loop": True}})
cid = c.get("id")
try:
    time.sleep(hold)
    g = req("GET", f"/api/v1/calls/{cid}") if cid else c
    print(json.dumps({"state": g.get("state"), "error": g.get("error") or g.get("_err"), "rtp": g.get("rtp")}))
finally:
    if cid: req("DELETE", f"/api/v1/calls/{cid}")
