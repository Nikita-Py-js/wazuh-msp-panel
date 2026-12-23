"""Read-only queue. Every request uses the current user's Indexer credentials."""
from access import valid_group
from wazuh_api import Problem, PROFILE

# Match rule names, never free-form event messages.
RULES = [
    ("Windows Defender disabled", "Отключена защита Defender",
     "Проверьте состояние защиты и причину отключения. Если изменение не согласовано, немедленно сообщите дежурному.", True),
    ("Malware detected", "Обнаружено вредоносное ПО",
     "Проверьте результат карантина и другие срабатывания на устройстве. Сохраните сведения о файле и сообщите дежурному.", True),
    ("New user account created", "Создана учётная запись",
     "Сверьте имя и инициатора с заявкой. Проверьте группы нового пользователя и его первые входы.", False),
    ("User account enabled", "Включена учётная запись",
     "Уточните причину включения у владельца. Проверьте последующие входы и назначенные права.", False),
    ("User added to group Administrators", "Изменён состав администраторов",
     "Сверьте участника и инициатора с заявкой на доступ. Если изменения не согласованы, передайте их ответственному за безопасность.", True),
    ("User added to group Администраторы", "Изменён состав администраторов",
     "Проверьте инициатора и согласование новых прав. При расхождении сообщите ответственному за безопасность.", True),
    ("User added to group Domain Admins", "Добавлен администратор домена",
     "Срочно проверьте инициатора и историю входов. Передайте данные дежурному специалисту по безопасности.", True),
    ("Registry modified - HKEY_LOCAL_MACHINE\\Software\\Policies\\Microsoft\\Windows Defender",
     "Изменены настройки Microsoft Defender", "Сверьте изменение с групповой политикой и проверьте состояние защиты в реальном времени. Само изменение не доказывает отключение защиты.", False),
    ("System service stopped - WinDefend", "Остановлена служба Defender",
     "Проверьте состояние защиты и журнал Defender. Уточните, проводилось ли обслуживание. При неожиданной остановке сообщите дежурному.", True),
    ("System service installed - AnyDesk", "Установлена служба AnyDesk",
     "Сверьте установку с заявкой на удалённый доступ. Проверьте инициатора установки и активные подключения.", False),
    ("The audit log was cleared", "Очищен журнал аудита",
     "Уточните причину очистки и проверьте инициатора. Сохраните доступные события до и после очистки.", True),
]


def search(api, index, query, fields, size=1000, sort=None):
    body = dict(query=query, size=size, _source=fields, track_total_hits=True)
    if sort:
        body["sort"] = sort
    r = api.call(api.indexer, "POST", "/"+index+"/_search", api.auth, body)
    if r.get("timed_out") or r["_shards"]["failed"]:
        raise Problem("Получены неполные данные. Повторите запрос.", 503)
    rows = [x["_source"] for x in r["hits"]["hits"]]
    return rows, r["hits"]["total"]["value"] > len(rows)


def groups(doc):
    g = doc.get("wazuh", {}).get("agent", {}).get("groups", [])
    return {v for v in (g if isinstance(g, list) else [g]) if valid_group(v)}


def incidents(api, payload):
    user = api.username
    if user != "admin":
        auth = api.call(api.indexer, "GET", "/_plugins/_security/authinfo", api.auth)
        if auth.get("user_name") != user or PROFILE not in auth.get("roles", []):
            raise Problem("Не назначен профиль MSP_Engineer.", 403)
    docs, more = search(api, "msp-client-directory-v1", {"match_all": {}}, ["wazuh.agent.groups"])
    if more:
        raise Problem("Справочник превышает 1000 групп. Проверьте настройки панели.")
    clients = sorted(set().union(*(groups(d) for d in docs)))
    client = payload.get("client", "")
    hours = payload.get("hours", 24)
    if client != "" and client not in clients:
        raise Problem("Группа недоступна.", 403)
    if hours not in (1, 24, 168):
        raise Problem("Неверный период.", 400)
    scope = [client] if client else clients
    out = dict(username=user, scope=clients, items=[], limited=False, hours=hours, client=client)
    if not scope:
        return out
    group = {"terms": {"wazuh.agent.groups": scope}}
    rules = [{"terms": {"wazuh.rule.level": ["critical", "high"]}}]
    rules.extend({"prefix": {"wazuh.rule.title": r[0]}} for r in RULES)
    selections = [
        ("Событие", "wazuh-findings-v5*", [group, {"range": {"@timestamp": {"gte": f"now-{hours}h", "lte":"now"}}},
          {"bool": {"should": rules, "minimum_should_match": 1}}],
         ["@timestamp","wazuh.rule.title","wazuh.rule.level","wazuh.agent.*"], [{"@timestamp":"desc"}]),
        ("Уязвимость", "wazuh-states-vulnerabilities*", [group, {"terms": {
            "vulnerability.severity":["Critical","High","critical","high"]}}],
         ["vulnerability.id","vulnerability.severity","package.name","package.version","wazuh.agent.*"],
         [{"vulnerability.severity":"asc"},{"vulnerability.id":"asc"}])]
    merged = {}
    for kind, index, filters, fields, sort in selections:
        fields = fields[:-1]+["wazuh.agent.name","wazuh.agent.id","wazuh.agent.groups"]
        rows, truncated = search(api, index, {"bool":{"filter":filters}}, fields, sort=sort)
        out["limited"] |= truncated
        for d in rows:
            visible = groups(d).intersection(scope)
            if not visible:
                continue
            agent = d["wazuh"]["agent"]
            when = d.get("@timestamp","")
            if kind == "Событие":
                rule = d["wazuh"]["rule"]
                raw = rule.get("title") or "Без названия"
                level = rule["level"]
                match = next((r for r in RULES if raw.startswith(r[0])), None)
                if not match and level not in ("critical","high"):
                    continue
                urgent = level=="critical" or bool(match and match[3])
                title, advice = match[1:3] if match else (
                    "Критическое срабатывание Wazuh" if urgent else "Срабатывание высокого уровня",
                    "Откройте события устройства в Threat Hunting за это время. Сверьте действия пользователя и процесса с заявкой. При подозрении на атаку передайте сведения дежурному.")
            else:
                v, pkg = d["vulnerability"], d.get("package",{})
                urgent = v["severity"].lower()=="critical"
                title = (v.get("id") or "Уязвимость")+" · "+(pkg.get("name") or "Компонент ОС")
                raw = title+" "+(pkg.get("version") or "")
                advice = "Сверьте версию с бюллетенем производителя. Согласуйте установку исправления и проверьте результат после повторной инвентаризации."
                when = ""
            for name in sorted(visible):
                key = (name, agent.get("id"),kind,raw,urgent)
                if key in merged:
                    merged[key]["count"] += 1
                else:
                    merged[key] = dict(client=name, host=agent.get("name") or agent.get("id"),
                        kind=kind, urgent=urgent, title=title, detail=raw, advice=advice, time=when, count=1)
    out["items"] = sorted(merged.values(), key=lambda i:(i["urgent"],i["time"]), reverse=True)
    return out
