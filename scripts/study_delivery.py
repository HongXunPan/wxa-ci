"""显式研究元数据的有界交接，只接受数值矩阵，不公开其内容。"""
import hashlib
import json
import os
import re
import stat
import subprocess

LIMIT = 8 * 1024


def require(ok, point):
    if not ok:
        raise ValueError(point)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "研究元数据字段重复")
        result[key] = value
    return result


def requested(kind, environment=None):
    environment = os.environ if environment is None else environment
    value = environment.get("WXA_STUDY_REPORT", "false")
    require(kind in ("offline", "research") and value in ("true", "false"), "研究元数据开关不符")
    require(value == "false" or kind == "research", "元数据交付只允许研究档位")
    return value == "true"


def validate_descriptor(value):
    require(type(value) is dict and set(value) == {"schema", "encoding", "size", "sha256", "data"} and
            type(value["schema"]) is int and value["schema"] == 1 and value["encoding"] == "numeric-matrix-v1" and
            type(value["size"]) is int and 0 < value["size"] <= LIMIT and type(value["data"]) is str and
            type(value["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", value["sha256"]), "研究元数据描述不符")
    data = value["data"].encode("ascii")
    require(len(data) == value["size"] and hashlib.sha256(data).hexdigest() == value["sha256"], "研究元数据摘要不符")
    payload = json.loads(data, object_pairs_hook=unique_object)
    require(type(payload) is dict and set(payload) == {"schema", "settings", "rows"} and
            type(payload["schema"]) is int and payload["schema"] == 1 and type(payload["settings"]) is list and
            len(payload["settings"]) == 7 and all(type(n) is int and 0 <= n < 2 ** 63 for n in payload["settings"]) and
            payload["settings"][:3] == [6, 1, 16], "研究元数据头不符")
    rows = payload["rows"]
    require(type(rows) is list and len(rows) == 96 and all(type(row) is list and len(row) == 18 and
            all(type(n) is int and 0 <= n < 2 ** 63 for n in row) for row in rows), "研究元数据矩阵不符")
    require([(row[0], row[2]) for row in rows] == [(case, strategy) for case in range(16) for strategy in range(6)] and
            all(row[1] == (0 if row[0] < 8 else 1) for row in rows), "研究元数据组合不完整")
    require(data == json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii"), "研究元数据编码不规范")
    return value


def read_descriptor(build):
    path = build / "research-study.json"
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and before.st_nlink == 1 and
                stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= 12 * 1024, "研究元数据文件不符")
        data = stream.read(12 * 1024 + 1); after = os.fstat(stream.fileno())
    version = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)
    require(len(data) == before.st_size and version(before) == version(after) == version(path.lstat()), "研究元数据已变化")
    return validate_descriptor(json.loads(data, object_pairs_hook=unique_object))


def prepare(progress, source, private, environment):
    require(requested("research", environment), "未开启研究元数据交付")
    with (private / "build.log").open("ab") as log:
        progress.run(6, ["/usr/bin/python3", "scripts/export_conversation_study.py"], cwd=source, env=environment,
                     stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, timeout=15)
