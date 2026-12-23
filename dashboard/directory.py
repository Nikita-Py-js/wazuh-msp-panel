"""One record per group. No agent identifiers or credentials go into the directory."""
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import urllib3
from access import valid_group
from wazuh_api import API

INDEX = "msp-client-directory-v1"
SVC = "msp_directory_sync"
FIELDS = ["total", "online", "offline", "pending", "never"]
MAPPING = {
    "dynamic": "strict",
    "properties": {
        "wazuh": {"properties": {"agent": {"properties": {"groups": {"type": "keyword"}}}}},
        "msp": {"properties": {**{f: {"type": "integer"} for f in FIELDS}, "updated": {"type": "date"}}}
    }
}


def fetch(api, path, size=500):
    rows, total = [], None
    while True:
        part = api.man(path+("&" if "?" in path else "?")+f"limit={size}&offset={len(rows)}")
        if total is not None and total != part["total_affected_items"]:
            raise RuntimeError("Inventory changed during pagination")
        total = part["total_affected_items"]
        rows.extend(part["affected_items"])
        if len(rows) == total:
            return rows
        if not part["affected_items"] or len(rows) > total:
            raise RuntimeError("Incomplete inventory")


def records(groups, agents, now):
    result = {g["name"]: dict.fromkeys(FIELDS, 0) for g in groups if valid_group(g["name"])}
    seen = set()
    for a in agents:
        if a["id"] in seen:
            raise RuntimeError("Duplicate agent")
        seen.add(a["id"])
        memberships = a.get("group") or []
        if isinstance(memberships, str):
            memberships = memberships.split(",")
        for name in set(memberships) & result.keys():
            row = result[name]
            row["total"] += 1
            field = {"active":"online","disconnected":"offline","pending":"pending",
                     "never_connected":"never"}.get(a["status"].lower().replace(" ","_"))
            if field:
                row[field] += 1
            else:
                raise RuntimeError("Unknown agent status")
    for g in groups:
        if g["name"] in result and result[g["name"]]["total"] != g["count"]:
            raise RuntimeError("Agent count changed during sync")
    return {hashlib.sha256(n.encode()).hexdigest(): {
        "wazuh":{"agent":{"groups":[n]}}, "msp":{**row,"updated":now}} for n,row in result.items()}


def sync():
    env = Path(os.environ["CREDENTIALS_DIRECTORY"])
    api = API("")
    api.auth = urllib3.make_headers(basic_auth=SVC+":"+(env/"writer").read_text().strip())
    reader = urllib3.make_headers(basic_auth=SVC+":"+(env/"reader").read_text().strip())
    api.token = api.call(api.manager, "POST", "/security/user/authenticate", reader)["data"]["token"]
    groups = fetch(api,"/groups?sort=name")
    agents = fetch(api,"/agents?select=id,group,status&sort=id")
    docs = records(groups, agents, datetime.now(timezone.utc).isoformat())
    old = api.call(api.indexer,"POST","/"+INDEX+"/_search",api.auth,
                   {"size":10000,"_source":False,"track_total_hits":True})["hits"]
    if len(old["hits"]) != old["total"]["value"]:
        raise RuntimeError("Directory too large for one page")
    stale = {h["_id"] for h in old["hits"]} - docs.keys()
    lines = []
    for key, value in docs.items():
        lines.extend([{"index":{"_id":key}},value])
    for key in stale:
        lines.append({"delete":{"_id":key}})
    if lines:
        res=api.indexer.request("POST",f"/{INDEX}/_bulk?refresh=wait_for",
            headers={**api.auth,"Content-Type":"application/x-ndjson"},
            body="".join(json.dumps(x)+"\n" for x in lines).encode(),redirect=False)
        if res.status!=200 or res.json()["errors"]:
            raise RuntimeError("Directory update rejected: HTTP "+str(res.status))
    print("Directory updated: %s groups, %s agents" % (len(docs),len(agents)))


if __name__ == "__main__":
    sync()
