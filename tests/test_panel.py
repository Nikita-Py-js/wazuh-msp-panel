import copy
import json
import pytest
import server
from access import check, inspect, policies, view
from wazuh_api import TEMPLATE, PROFILE, Problem


def sample():
    n = "engineer01"
    role = {"id":100, "rules":[101], "policies":[102,103], "users":[]}
    return dict(profile=copy.deepcopy(TEMPLATE), mappings={PROFILE:{"backend_roles":[PROFILE]}},
                users={n:{"attributes":{"clients":'"A","B"'}, "backend_roles":[PROFILE]},
                       "admin":{"reserved": True}, "engineer02":{"backend_roles":[]}},
                groups={x:{"count":0} for x in ("default","A","B","C")},
                roles={"role_"+n:role},
                policies={str(i):{"id":102+i, "policy":body} for i,body in enumerate(policies(["A","B"]))},
                rules={"mapping_"+n:{"id":101,"rule":{"FIND":{"user_name":n}}, "roles":[100]}})


def req(s, **kw):
    return dict(dict(revision=view(s)["revision"], action="assign", name="engineer01", clients=["C"]), **kw)


def test_drift_and_conflicts():
    s=sample()
    assert inspect(s,"engineer01")["state"]=="active"
    assert inspect(s,"engineer02")["state"]=="paused"
    assert check(s,req(s)) == (["A","B"],["C"])
    s["users"]["engineer01"]["attributes"]["clients"]='"B"'
    assert inspect(s,"engineer01")["state"]=="drift"
    s["roles"]["role_engineer01"]["users"]=[300]
    assert inspect(s,"engineer01")["state"]=="conflict"
    with pytest.raises(Problem):
        check(s,req(s))


@pytest.mark.parametrize("opts", [dict(name="admin"),dict(clients=["*"]),dict(clients=["A","A"]),
    dict(name="../admin"),dict(clients=["default"]),dict(clients=[]),dict(clients=["ABC"]),
    dict(revision="old"),dict(action="group",name="DEFAULT"),dict(action="group",name="a"),
    dict(action="create", name="engineer01",password="AVeryGoodPw!2026")])
def test_protection(opts):
    s=sample()
    with pytest.raises(Problem):
        check(s,req(s,**opts))


def test_wider_profile():
    s=sample()
    s["profile"]["index_permissions"][0].pop("dls")
    assert not view(s)["profile"]
    with pytest.raises(Problem):
        check(s,req(s))


def test_session_and_journal(tmp_path,monkeypatch):
    class Stub:
        def __init__(self,password): pass
        def load(self): return sample()
        def close(self): pass
    monkeypatch.setattr(server,"API",Stub)
    monkeypatch.setattr(server,"DB",tmp_path/"log.db")
    monkeypatch.setattr(server,"sync",lambda api,s,p,d:d.append("OK"))
    client=server.app.test_client()
    url="http://127.0.0.1:18765"
    headers={"Origin":url,"X-MSP":"1"}
    def post(what,body):
        return client.post("/api/"+what,base_url=url,json=body,headers=headers)
    assert post("state",{}).status_code==401
    data=post("login",{"password":"private"}).get_json()
    assert len(data["engineers"])==2 and len(data["clients"])==3
    headers["Authorization"]="Bearer "+data["session"]
    headers["Origin"]="http://attacker.invalid"
    assert post("apply",req(sample())).status_code==403
    headers["Origin"]=url
    assert post("apply",req(sample(),revision="old")).status_code==409
    res=post("apply",req(sample(),action="create",name="engineer03",password="PrivateSecret!123"))
    assert res.status_code==200 and len(res.get_json()["history"])==1
    assert b"PrivateSecret" not in res.data+server.DB.read_bytes()
    assert post("logout",{}).status_code==200 and post("state",{}).status_code==401
