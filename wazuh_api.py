"""Wazuh 5.0 Manager and Indexer APIs. No client-supplied hosts or URLs."""
import json
import os
from pathlib import Path
import urllib3

PROFILE = "MSP_Engineer"
DLS = '{"terms":{"wazuh.agent.groups":[$' + '{attr.internal.clients}]}}'
DATA = ["*wazuh-findings-v5*", "*wazuh-events-v5*", "wazuh-states-inventory-*",
        "wazuh-states-vulnerabilities-*", "wazuh-states-fim-*", "wazuh-states-sca-*",
        "*wazuh-active-responses*"]
REFERENCE = ["wazuh-threatintel-enrichments*", "wazuh-threatintel-decoders*",
             "wazuh-threatintel-integrations-*", "wazuh-threatintel-rules-*",
             "wazuh-threatintel-kvdbs-*", "wazuh-threatintel-filters-*"]
CLUSTER = ["cluster_composite_ops_ro", "cluster:admin/opensearch/securityanalytics/detector/search"]
TEMPLATE = dict(cluster_permissions=CLUSTER, tenant_permissions=[], index_permissions=[
    dict(index_patterns=DATA, dls=DLS, allowed_actions=["read"]),
    dict(index_patterns=[".kibana*"], allowed_actions=["read"]),
    dict(index_patterns=REFERENCE, allowed_actions=["read"])
])


class Problem(Exception):
    def __init__(self, message, status=409):
        self.status = status
        super().__init__(message)


class API:
    def __init__(self, password, *, cert_dir=None, username="admin"):
        self.username = username
        directory = Path(os.environ.get("WAZUH_CONFIG", "/etc/wazuh-msp"))
        tls = dict(cert_reqs="CERT_REQUIRED", retries=False,
                   timeout=urllib3.Timeout(connect=3, read=12))
        self.manager = urllib3.HTTPSConnectionPool("127.0.0.1", 55000,
            ca_certs=str(directory / "manager-ca.pem"), **tls)
        # Client certificates are only used by the local operator during provisioning.
        options = {} if not cert_dir else dict(cert_file=cert_dir+"/admin.pem",
                                                key_file=cert_dir+"/admin-key.pem")
        self.indexer = urllib3.HTTPSConnectionPool("127.0.0.1", 9200,
            ca_certs=str(directory / "indexer-ca.pem"), **tls, **options)
        self.auth = urllib3.make_headers(basic_auth=username+":"+password) if not cert_dir else {}
        self.token = None

    def close(self):
        self.manager.close()
        self.indexer.close()
        self.auth.clear()
        self.token = None

    def call(self, pool, method, path, auth, data=None):
        service = "Manager" if pool is self.manager else "Indexer"
        try:
            r = pool.request(method, path, body=json.dumps(data).encode() if data is not None else None,
                             headers={**auth, "Content-Type": "application/json"}, redirect=False)
            if r.status == 401:
                raise Problem(f"{service} отклонил авторизацию.", 401)
            if not 200 <= r.status < 300:
                raise Problem(f"{service} · {method} {path.split('?')[0]} · HTTP {r.status}. "
                              "Проверьте права и журнал API.", 502)
            result = json.loads(r.data) if r.data else {}
            if service == "Manager" and (result.get("error") or result.get("data", {}).get("total_failed_items")):
                raise Problem(f"Manager отклонил {method} {path.split('?')[0]}. Код {result.get('error')}.", 502)
            if service == "Indexer" and result.get("status") in ("ERROR", "BAD_REQUEST", "FORBIDDEN"):
                raise Problem(f"Indexer отклонил {method} {path}.", 502)
            return result
        except (ValueError, OSError, urllib3.exceptions.HTTPError):
            raise Problem(f"{service} недоступен. Проверьте TLS и состояние службы.", 502) from None

    def idx(self, path, method="GET", data=None):
        return self.call(self.indexer, method, "/_plugins/_security/api"+path, self.auth, data)

    def man(self, path, method="GET", data=None):
        for attempt in range(2):
            if not self.token:
                secret = Path(os.environ["CREDENTIALS_DIRECTORY"], "manager").read_text().rstrip("\r\n")
                info = self.call(self.manager, "POST", "/security/user/authenticate",
                                 urllib3.make_headers(basic_auth="wazuh:"+secret))
                self.token = info["data"]["token"]
            try:
                return self.call(self.manager, method, path, {"Authorization": "Bearer "+self.token}, data).get("data", {})
            except Problem as e:
                if attempt or e.status != 401:
                    raise
                self.token = None  # RBAC updates can invalidate Manager JWTs

    def all(self, path):
        rows, offset = {}, 0
        while True:
            page = self.man(f"{path}?limit=500&offset={offset}")
            for item in page["affected_items"]:
                rows[item["name"]] = item
            offset += len(page["affected_items"])
            if offset >= page["total_affected_items"]:
                return rows
            if not page["affected_items"] or offset > 50000:
                raise Problem("Manager вернул неполный список. Обновите данные.")

    def load(self):
        fields = ("attributes", "reserved", "hidden", "backend_roles", "opendistro_security_roles")
        users = {name: {key: item.get(key) for key in fields}
                 for name, item in self.idx("/internalusers?filter_path="+",".join("*."+f for f in fields)).items()}
        return dict(users=users, profile=self.idx("/roles").get(PROFILE),
                    mappings=self.idx("/rolesmapping"), groups=self.all("/groups"),
                    roles=self.all("/security/roles"), policies=self.all("/security/policies"),
                    rules=self.all("/security/rules"))
