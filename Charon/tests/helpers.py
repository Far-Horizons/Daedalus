# Building resolved.json files the way Huginn writes them (see Huginn's HuginnIO), for Charon's tests.
# Names are under example.com and addresses are documentation addresses (192.0.2.0/24): nothing here is real.
import json


def cname(owner, value):
    return {"owner": owner, "rtype": "CNAME", "value": value}


def a(owner, ip):
    return {"owner": owner, "rtype": "A", "value": ip}


def entry(name, *records, source="input"):
    return {"name": name, "source": source, "records": list(records)}


def dangling(name, target, source="input"):
    return entry(name, cname(name, target), source=source) | {"target": target}


def wildcard(name, ips=(), dangling_targets=(), rejected=0):
    return {"name": name, "ips": list(ips), "dangling_targets": list(dangling_targets), "rejected": rejected}


def huginn_json(**lists):
    # every list Huginn writes, empty unless given
    data = {"generated_at": "2026-12-18T10:00:00Z", "complete": True, "stop_reason": None, "unchecked": 0,
            "resolved": [], "exist_without_ip": [], "dangling": [], "gone": [], "failed": [], "wildcards": [],
            "unknown_parents": [], "unverified": []}
    data.update(lists)
    return data


def write_huginn_json(path, **lists):
    path.write_text(json.dumps(huginn_json(**lists)))
    return path
