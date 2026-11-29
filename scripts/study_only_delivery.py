"""纯研究的通用数值封套；不保留私有策略、词典、夹具或程序归档。"""
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import zipfile

from ci_contract import context, require, unique_object, recipient_fingerprint
from research_encryption import validate_tools, tool_environment

REPORT, CIPHER, ENVELOPE = "study-report.json", "study-bundle.zip.age", "study-envelope.json"
MAX_REPORT, MAX_META, MAX_PLAIN, MAX_CIPHER = 8192, 16384, 32768, 65536


def _identity(source, ci, source_sha, expected_ci):
    require(type(source) is dict and source == {"repository": "HongXunPan/wechat-assistant", "sha": source_sha,
            "ref": "refs/heads/main"} and type(ci) is dict and ci == expected_ci and
            type(ci.get("run_id")) is int and type(ci.get("run_attempt")) is int, "纯研究来源身份不符")


def validate_manifest(value, source_sha, ci):
    require(type(value) is dict and set(value) == {"schema", "delivery", "source", "ci", "dataset", "execution", "report"} and
            type(value["schema"]) is int and value["schema"] == 1 and value["delivery"] == "study-only", "纯研究清单格式不符")
    _identity(value["source"], value["ci"], source_sha, ci)
    d = value["dataset"]
    require(type(d) is dict and set(d) == {"id", "version", "baseline_source_sha", "fixture_sha256", "algorithm_sha256"} and
            d["id"] == "conversation-challenge-v1" and type(d["version"]) is int and d["version"] == 1 and
            type(d["baseline_source_sha"]) is str and re.fullmatch("[0-9a-f]{40}", d["baseline_source_sha"]) and
            all(type(d[k]) is str and re.fullmatch("[0-9a-f]{64}", d[k]) for k in ("fixture_sha256", "algorithm_sha256")),
            "纯研究数据集描述不符")
    e = value["execution"]
    require(type(e) is dict and set(e) == {"python", "study_tests", "app_built", "native_tests"} and
            type(e["python"]) is str and re.fullmatch(r"3\.[0-9]{1,2}\.[0-9]{1,3}", e["python"]) and
            e["study_tests"] == "passed" and e["app_built"] is False and e["native_tests"] is False, "纯研究执行声明不符")
    r = value["report"]
    require(type(r) is dict and set(r) == {"name", "encoding", "size", "sha256", "cases", "strategies", "rows"} and
            r["name"] == REPORT and r["encoding"] == "numeric-matrix-v1" and
            all(type(r[k]) is int and r[k] == n for k, n in (("cases", 16), ("strategies", 6), ("rows", 96))) and
            type(r["size"]) is int and 0 < r["size"] <= MAX_REPORT and type(r["sha256"]) is str and
            re.fullmatch("[0-9a-f]{64}", r["sha256"]), "纯研究报告描述不符")
    return value


def validate_matrix(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_REPORT, "纯研究矩阵超限")
    value = json.loads(raw.decode("ascii"), object_pairs_hook=unique_object)
    require(type(value) is dict and set(value) == {"schema", "settings", "rows"} and
            type(value["schema"]) is int and value["schema"] == 1, "纯研究矩阵格式不符")
    settings, rows = value["settings"], value["rows"]
    require(type(settings) is list and len(settings) == 7 and all(type(n) is int and 0 <= n < 2 ** 63 for n in settings) and
            settings[:3] == [6, 1, 16], "纯研究数值参数不符")
    require(type(rows) is list and len(rows) == 96 and all(type(row) is list and len(row) == 18 and
            all(type(n) is int and 0 <= n < 2 ** 63 for n in row) for row in rows), "纯研究数值字段不符")
    require([(r[0], r[2]) for r in rows] == [(c, s) for c in range(16, 32) for s in range(6)] and
            all(r[1] == (0 if r[0] < 24 else 1) and r[3] == 6 for r in rows), "纯研究数值组合不符")
    require(raw == json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii"), "纯研究数值编码不规范")
    return value


def validate_envelope(value, source_sha, ci, fingerprint):
    require(type(value) is dict and set(value) == {"schema", "delivery", "format", "source", "ci", "recipient_sha256", "cipher"}
            and type(value["schema"]) is int and value["schema"] == 1 and value["delivery"] == "study-only" and
            value["format"] == "age-v1" and value["recipient_sha256"] == fingerprint, "纯研究封套格式不符")
    _identity(value["source"], value["ci"], source_sha, ci)
    c = value["cipher"]
    require(type(c) is dict and set(c) == {"name", "size", "sha256"} and c["name"] == CIPHER and
            type(c["size"]) is int and 0 < c["size"] <= MAX_CIPHER and
            type(c["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", c["sha256"]), "纯研究密文描述不符")
    return value


def _read(path, limit):
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.geteuid() and
                stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= limit, "纯研究固定文件不符")
        raw = stream.read(limit + 1); after = os.fstat(stream.fileno())
    version = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)
    require(len(raw) == before.st_size and version(before) == version(after) == version(path.lstat()), "纯研究文件已变化")
    return raw


def _inner(payload, source_sha, ci):
    require({p.name for p in payload.iterdir()} == {REPORT, "manifest.json"}, "纯研究内层成员不符")
    raw = _read(payload / REPORT, MAX_REPORT); validate_matrix(raw)
    manifest = validate_manifest(json.loads(_read(payload / "manifest.json", MAX_META), object_pairs_hook=unique_object), source_sha, ci)
    require(manifest["report"]["size"] == len(raw) and manifest["report"]["sha256"] == hashlib.sha256(raw).hexdigest(),
            "纯研究数值文件摘要不符")
    members = {REPORT: raw, "manifest.json": json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")}
    target = io.BytesIO()
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, data in members.items():
            info = zipfile.ZipInfo(name); info.external_attr = (stat.S_IFREG | 0o600) << 16
            archive.writestr(info, data)
    require(0 < target.tell() <= MAX_PLAIN, "纯研究内层归档超限")
    return manifest, target.getvalue()


def seal(payload, delivery, tools, recipient):
    source_sha, ci = context()
    validate_tools(tools)
    manifest, plain = _inner(payload, source_sha, ci)
    state = delivery.lstat()
    require(stat.S_ISDIR(state.st_mode) and state.st_uid == os.geteuid() and stat.S_IMODE(state.st_mode) == 0o700 and
            not delivery.is_symlink() and not any(delivery.iterdir()), "纯研究交付目录必须私有且为空")
    created, complete = [], False
    try:
        cipher = delivery / CIPHER
        fd = os.open(str(cipher), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created.append(cipher)
        with os.fdopen(fd, "wb") as output:
            result = subprocess.run([str(tools / "age"), "-e", "-r", recipient], input=plain, stdout=output,
                stderr=subprocess.PIPE, env=tool_environment(tools), timeout=60)
            require(result.returncode == 0 and len(result.stderr) <= 65536, "纯研究加密未完成")
            output.flush(); os.fsync(output.fileno())
        encrypted = _read(cipher, MAX_CIPHER)
        envelope = {"schema": 1, "delivery": "study-only", "format": "age-v1", "source": manifest["source"],
                    "ci": manifest["ci"], "recipient_sha256": recipient_fingerprint(recipient),
                    "cipher": {"name": CIPHER, "size": len(encrypted), "sha256": hashlib.sha256(encrypted).hexdigest()}}
        encoded = (json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        require(len(encoded) <= MAX_META, "纯研究封套超限")
        fd = os.open(str(delivery / ENVELOPE), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created.append(delivery / ENVELOPE)
        with os.fdopen(fd, "wb") as output:
            output.write(encoded); output.flush(); os.fsync(output.fileno())
        complete = True
        return envelope
    finally:
        if not complete:
            for path in created:
                path.unlink()
