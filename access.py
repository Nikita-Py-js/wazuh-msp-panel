"""Synchronize a personal Manager role and the Indexer clients attribute."""
from hashlib import sha256
import json
import re
from fnmatch import fnmatchcase
from wazuh_api import DLS, PROFILE, TEMPLATE, Problem

USER = re.compile(r"[a-z][a-z0-9_.-]{1,39}")
GROUP = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
PROTECTED = {"admin", "wazuh", "wazuh-admin", "wazuh-manager", "wazuh-wui", "kibanaserver",
             "wazuh-internal-client", "kibana", "root", "logstash", "readall", "snapshotrestore"}
AGENTS = ["agent:read", "agent:restart", "agent:reload", "agent:upgrade", "agent:scan_vulnerability"]
GROUPS = ["group:read", "group:update_config"]


def digest(value):
    return sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def valid_user(name):
    return isinstance(name, str) and USER.fullmatch(name) and name not in PROTECTED


def valid_group(name):
    return isinstance(name, str) and GROUP.fullmatch(name) and name.lower() != "default"


def names(items):
    return set(items or [])


def profile_ok(s):
    role = s["profile"] or {}
    mapping = s["mappings"].get(PROFILE, {})
    def block(b):
        return (tuple(sorted(b["index_patterns"])), tuple(sorted(b["allowed_actions"])),
                "".join((b.get("dls") or "").split()))
    baseline = sorted(map(block, TEMPLATE["index_permissions"]))
    directory = block(dict(index_patterns=["msp-client-directory-v1"], allowed_actions=["read"], dls=DLS))
    return (not role.get("tenant_permissions") and
            names(role.get("cluster_permissions")) == names(TEMPLATE["cluster_permissions"]) and
            sorted(map(block, role.get("index_permissions", []))) in (baseline,sorted(baseline+[directory])) and
            names(mapping.get("backend_roles")) == {PROFILE} and not any(
                mapping.get(k) for k in ("users", "hosts", "and_backend_roles")))


def bootstrap(api):
    s = api.load()
    if profile_ok(s):
        return
    if any(PROFILE in (v.get("backend_roles") or []) for v in s["users"].values()):
        raise Problem("Backend role уже назначена. Проверьте профиль вручную.")
    if not s["profile"]:
        if PROFILE in s["mappings"]:
            raise Problem("Обнаружена привязка к отсутствующей роли. Нужна проверка.")
        api.idx("/roles/"+PROFILE, "PUT", TEMPLATE)
    temp = api.load()
    temp["mappings"][PROFILE] = {"backend_roles": [PROFILE]}
    if not profile_ok(temp) or PROFILE in s["mappings"]:
        raise Problem("Профиль MSP_Engineer отличается от шаблона. Изменения остановлены.")
    api.idx("/rolesmapping/"+PROFILE, "PUT", {"backend_roles": [PROFILE]})
    if not profile_ok(api.load()):
        raise Problem("Не удалось проверить общую роль.")


def policies(groups):
    return [dict(actions=actions, resources=[prefix+x for x in sorted(groups)], effect="allow")
            for actions, prefix in [(AGENTS, "agent:group:"), (GROUPS, "group:id:")]]


def canonical(p):
    return dict(actions=sorted(p.get("actions", [])), resources=sorted(p.get("resources", [])),
                effect=p.get("effect", "").lower())


def eligible(name, user):
    return (valid_user(name) and not user.get("reserved") and not user.get("hidden") and
            (PROFILE in (user.get("backend_roles") or []) or
             (user.get("attributes") or {}).get("msp_panel") == "1" or
             re.fullmatch(r"engineer[0-9]+", name)))


def inspect(s, name):
    u = s["users"].get(name, {})
    attrs = u.get("attributes") or {}
    br = names(u.get("backend_roles"))
    role = s["roles"].get("role_"+name, {})
    rule = s["rules"].get("mapping_"+name, {})
    enabled = PROFILE in br
    issues = []
    if br-{PROFILE} or u.get("opendistro_security_roles"):
        issues.append("Дополнительные роли Indexer")
    for key, m in s["mappings"].items():
        if key in (PROFILE, "wazuh_ai_assistant"):
            continue
        if (any(fnmatchcase(name, p) for p in m.get("users", [])) or
            any(fnmatchcase(PROFILE, p) for p in m.get("backend_roles", []))):
            issues.append("Внешняя привязка Indexer · "+key)
    try:
        clients = json.loads("["+attrs.get("clients", "")+"]")
        if not all(valid_group(x) for x in clients) or len(set(clients)) != len(clients):
            raise ValueError()
    except (TypeError, ValueError):
        clients = []
        issues.append("Проверьте атрибут clients")
    if rule and (rule["id"] < 100 or rule["rule"] != {"FIND": {"user_name": name}}
                 or names(rule["roles"])-{role.get("id")}):
        issues.append("Нестандартная привязка Manager")
    if role and (role["id"] < 100 or role["users"] or names(role["rules"])-{rule.get("id")}):
        issues.append("Роль Manager используется совместно")
    for r in s["rules"].values():
        if r.get("id") != rule.get("id") and r.get("roles") and (
            '"'+name+'"' in json.dumps(r["rule"]) or PROFILE in json.dumps(r["rule"])):
            issues.append("Дополнительное правило Manager · "+r["name"])
    linked = bool(rule and role and rule["id"] in role["rules"])
    attached = [p for p in s["policies"].values() if p["id"] in role.get("policies", [])]
    sets = {}
    if len(attached) != len(role.get("policies", [])):
        issues.append("Не все политики видны")
    for p in attached:
        body = canonical(p["policy"])
        for kind, allowed, prefix in [("agents", AGENTS, "agent:group:"), ("groups", GROUPS, "group:id:")]:
            res = body["resources"]
            if (p["id"] >= 100 and body["actions"] == sorted(allowed) and body["effect"] == "allow"
                and res and all(x.startswith(prefix) and valid_group(x[len(prefix):]) for x in res)):
                sets.setdefault(kind, []).extend(x[len(prefix):] for x in res)
                break
        else:
            issues.append("Нестандартная политика · "+p["name"])
    agent, group = [sorted(sets.get(k, [])) if linked else [] for k in ("agents", "groups")]
    missing = (set(clients)|set(agent)|set(group))-set(s["groups"])
    active = enabled and linked and clients and sorted(clients) == agent == group and not missing
    state = "conflict" if issues else ("active" if active else (
        "paused" if not enabled and not linked and not clients else "drift"))
    return dict(name=name, clients=sorted(clients), agents=agent, groups=group, enabled=enabled,
                state=state, issues=issues, missing=sorted(missing))


def view(s):
    version = digest({k: v if k != "groups" else sorted(v) for k, v in s.items()})
    return dict(revision=version, profile=profile_ok(s),
                clients=[dict(name=n, count=s["groups"][n].get("count", 0))
                         for n in sorted(s["groups"], key=str.lower) if valid_group(n)],
                engineers=[inspect(s, n) for n in sorted(s["users"]) if eligible(n, s["users"][n])])


def check(s, payload):
    current = view(s)
    if payload.get("revision") != current["revision"]:
        raise Problem("Данные Wazuh изменились. Обновите список перед сохранением.")
    name = payload.get("name")
    if payload.get("action") == "group":
        if not valid_group(name) or name.lower() in {x.lower() for x in s["groups"]}:
            raise Problem("Нужно уникальное имя группы из латинских букв, цифр, точки, дефиса или _.")
        return [], []
    if not current["profile"]:
        raise Problem("Общий профиль MSP_Engineer отличается от шаблона. Запись закрыта.")
    if not valid_user(name) or payload.get("action") not in ("create", "assign", "pause"):
        raise Problem("Недопустимый логин или операция.")
    old = inspect(s, name)
    if old["issues"]:
        raise Problem("Проверьте права вручную. "+" / ".join(old["issues"]))
    new = payload["action"] == "create"
    if new:
        if (name in s["users"] or "role_"+name in s["roles"] or "mapping_"+name in s["rules"]):
            raise Problem("Логин или имя роли уже заняты.")
        pw = payload.get("password")
        if not isinstance(pw, str) or not 12 <= len(pw) <= 72 or not all(
                re.search(x, pw) for x in ("[A-Z]", "[a-z]", "[0-9]", "[^a-zA-Z0-9 ]")) or len(pw.encode()) > 72:
            raise Problem("Пароль от 12 символов до 72 байт, нужны A–Z, a–z, цифра и спецсимвол.")
    elif name not in s["users"] or not eligible(name, s["users"][name]):
        raise Problem("Пользователь не управляется панелью.")
    groups = payload.get("clients")
    if (not isinstance(groups, list) or any(not valid_group(x) or x not in s["groups"] for x in groups)
            or len(set(groups)) != len(groups) or bool(groups) == (payload["action"] == "pause")):
        raise Problem("Проверьте выбранные клиентские группы.")
    return old["clients"], sorted(groups)


def sync(api, s, payload, done):
    """Detach before a scope change. Never edit an existing policy in place.
    Incomplete runs are visible and resumable from live API state."""
    name, action = payload["name"], payload["action"]
    _, target = check(s, payload)
    if action == "group":
        api.man("/groups", "POST", {"group_id": name})
        done.append("Группа создана")
        if name not in api.all("/groups"):
            raise Problem("Группа не найдена после создания.")
        return

    userpath = "/internalusers/"+name
    if action == "create":
        # Recheck before PUT, which can otherwise overwrite an internal user.
        if name in api.idx("/internalusers?filter_path=*.reserved"):
            raise Problem("Пользователь уже существует.")
        api.idx(userpath, "PUT", dict(password=payload["password"], backend_roles=[],
                                      attributes={"msp_panel": "1"}))
        done.append("Создана учётная запись без профиля")
        s = api.load()
    user = s["users"][name]
    role_name, rule_name = "role_"+name, "mapping_"+name
    role, rule = s["roles"].get(role_name), s["rules"].get(rule_name)
    if target:
        for collection, label, body in [
            ("roles", role_name, {}),
            ("rules", rule_name, {"rule": {"FIND": {"user_name": name}}})]:
            if label not in s[collection]:
                api.man("/security/"+collection, "POST", dict(name=label, **body))
                done.append("Создано "+label)
                s[collection] = api.all("/security/"+collection)
        role, rule = s["roles"][role_name], s["rules"][rule_name]

    def link(kind, ids, method):
        if ids:
            key = "rule_ids" if kind == "rules" else "policy_ids"
            path = f"/security/roles/{role['id']}/{kind}?{key}="+",".join(map(str, sorted(ids)))
            api.man(path, method)
            done.append(("Подключено " if method == "POST" else "Отключено ")+kind)

    desired = set()
    if target:
        for body in policies(target):
            label = "msp_"+body["actions"][0].split(":")[0]+"_"+digest(canonical(body))[:20]
            p = next((p for p in s["policies"].values() if p["id"] >= 100
                      and canonical(p["policy"]) == canonical(body)), None)
            if not p:
                api.man("/security/policies", "POST", {"name": label, "policy": body})
                done.append("Создана политика "+label)
                p = api.all("/security/policies")[label]
            if canonical(p["policy"]) != canonical(body) or p["id"] < 100:
                raise Problem("Неверный состав политики. Применение остановлено.")
            desired.add(p["id"])

    # Do not apply a stale ACL if another admin changed the role during preparation.
    fresh = api.load()
    if (fresh["users"].get(name) != user or not profile_ok(fresh)
        or fresh["roles"].get(role_name) != role or fresh["rules"].get(rule_name) != rule
        or inspect(fresh, name)["issues"] or set(target)-fresh["groups"].keys()):
        raise Problem("Назначения изменились во время подготовки. Обновите список.")
    actual = {digest(canonical(p["policy"])) for p in fresh["policies"].values() if p["id"] in desired}
    if target and actual != {digest(canonical(p)) for p in policies(target)}:
        raise Problem("Состав политик изменился.")

    if rule and role and rule["id"] in role["rules"]:
        link("rules", {rule["id"]}, "DELETE")
    attrs = dict(user.get("attributes") or {}, msp_panel="1")
    attrs.pop("clients", None)
    if target:
        attrs["clients"] = ",".join(json.dumps(x) for x in target)
    api.idx(userpath, "PATCH", [{"op":"add","path":"/attributes","value":attrs},
                               {"op":"add","path":"/backend_roles","value":[PROFILE] if target else []}])
    done.append("Обновлён Indexer")
    if role:
        attached = set(role["policies"])
        link("policies", attached-desired, "DELETE")
        link("policies", desired-attached, "POST")
    if target:
        link("rules", {rule["id"]}, "POST")
    result = inspect(api.load(), name)
    if result["state"] != ("active" if target else "paused") or result["clients"] != target:
        raise Problem("Повторное чтение показало расхождение прав. Проверьте назначения.")
    done.append("Сверены обе системы")
