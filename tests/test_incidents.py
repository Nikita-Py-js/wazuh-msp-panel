import server
import pytest
from incidents import incidents
from wazuh_api import Problem

class Engineer:
    username = "engineer01"
    auth = {}
    indexer = None
    allowed = True
    def __init__(self,*args,**kwargs): pass
    def close(self): pass
    def call(self,pool,method,path,auth,body=None):
        if path.endswith("authinfo"):
            return dict(user_name=self.username,roles=["MSP_Engineer"] if self.allowed else [])
        def doc(group):
            return {"wazuh":{"agent":{"groups":[group],"id":"002","name":"Device"},
                             "rule":{"title":"New user account created","level":"low"}}}
        if "directory" in path:
            rows=[doc("A")]
        else:
            assert body["query"]["bool"]["filter"][0]=={"terms":{"wazuh.agent.groups":["A"]}}
            rows=[doc("A"),doc("A"),doc("B")] if "findings" in path else [
                dict(doc("A"), vulnerability=dict(id="CVE-test",severity="Critical"))]
        return dict(_shards=dict(failed=0),hits=dict(total=dict(value=len(rows)),
                    hits=[dict(_source=x) for x in rows]))

def test_scope():
    a=Engineer()
    d=incidents(a,{})
    assert [r["count"] for r in d["items"]]==[1,2]
    assert all(r["client"]=="A" for r in d["items"])
    assert d["items"][0]["urgent"]
    with pytest.raises(Problem): incidents(a,{"client":"B"})
    a.allowed=False
    with pytest.raises(Problem): incidents(a,{})

def test_engineer_cannot_admin(monkeypatch):
    monkeypatch.setattr(server,"API",Engineer)
    monkeypatch.setattr(server,"sessions",{})
    monkeypatch.setattr(server,"attempts",server.deque())
    client=server.app.test_client()
    origin="http://127.0.0.1:18765"
    headers={"Origin":origin,"X-MSP":"1"}
    def post(path,**kw):
        return client.post("/api/"+path,base_url=origin,json=kw,headers=headers)
    login=post("login",username="engineer01",password="fake").get_json()
    headers["Authorization"]="Bearer "+login["session"]
    assert "history" not in post("state").get_json()
    assert post("apply",action="group").status_code==403
    assert post("incidents",client="B").status_code==403
    assert post("incidents",client="A").status_code==200
    assert post("logout").status_code==200
    assert post("incidents").status_code==401
