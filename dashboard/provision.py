"""One-time setup for an isolated directory with two limited service principals."""
from pathlib import Path
import secrets, os, json
from wazuh_api import API, PROFILE, DLS
from access import profile_ok
from directory import INDEX, MAPPING, SVC

os.umask(0o077)
base=Path('/etc/wazuh-msp')
os.environ['CREDENTIALS_DIRECTORY']=str(base)
api=API(None, cert_dir='/etc/wazuh-indexer/certs')
s=api.load()
if not profile_ok(s):
    raise SystemExit("Check the baseline MSP role first")
acl=dict(allowed_actions=["read"],index_patterns=[INDEX],dls=DLS)
if not (base/"before-directory.json").exists():
    (base/"before-directory.json").write_text(json.dumps(s["profile"]))
if not (base/"reader").exists():
    if any(u["username"]==SVC for u in api.man("/security/users?limit=500")["affected_items"]) or SVC in s["roles"] or SVC in s["users"] or SVC in api.idx("/roles"):
        raise SystemExit("Unexpected service accounts, refusing to overwrite")
    if api.indexer.request("HEAD","/"+INDEX,headers=api.auth,redirect=False).status!=404:
        raise SystemExit("Index already exists")
    for key in ("reader","writer"):
        (base/key).write_text(secrets.token_hex(19)+"Bz7_")
def post(path, body):
    return api.man("/security/"+path,"POST",body)
if SVC not in s["roles"]:
    post("roles",{"name":SVC})
role=api.all("/security/roles")[SVC]
for action,resource in [("group:read","group:id:*"),("agent:read","agent:id:*")]:
    name=SVC+"_"+action.split(":")[0]
    body=dict(actions=[action],resources=[resource],effect="allow")
    name=next((k for k,p in s['policies'].items() if p['policy']==body),name)
    if name not in s["policies"]:
        post("policies",dict(name=name,policy=body))
    pol=api.all("/security/policies")[name]
    if pol["policy"]!=body:
        raise SystemExit("Directory policy mismatch")
    if pol["id"] not in role["policies"]:
        post(f"roles/{role['id']}/policies?policy_ids={pol['id']}",None)
def finduser():
    return next((u for u in api.man("/security/users?limit=500")["affected_items"] if u["username"]==SVC),None)
if not finduser():
    post("users",{"username":SVC,"password":(base/"reader").read_text()})
u=finduser()
if role['id'] not in u['roles']:
    post(f"users/{u['id']}/roles?role_ids={role['id']}",None)
if api.indexer.request("HEAD","/"+INDEX,headers=api.auth,redirect=False).status==404:
    api.call(api.indexer,"PUT","/"+INDEX,api.auth,{"settings":{"number_of_shards":1,"number_of_replicas":0},"mappings":MAPPING})
if SVC not in s["users"]:
    api.idx("/internalusers/"+SVC,"PUT",{"password":(base/"writer").read_text(),"backend_roles":[]})
if SVC not in api.idx("/roles"):
    api.idx("/roles/"+SVC,"PUT",dict(cluster_permissions=["indices:data/write/bulk*"],
        index_permissions=[dict(index_patterns=[INDEX],allowed_actions=["read","write"])],tenant_permissions=[]))
if SVC not in s['mappings']:
    api.idx("/rolesmapping/"+SVC,"PUT",{"users":[SVC]})
if not any(p["index_patterns"]==[INDEX] for p in s["profile"]["index_permissions"]):
    api.idx("/roles/"+PROFILE,"PATCH",[{"op":"add","path":"/index_permissions/-","value":acl}])
print("Directory provisioned")
