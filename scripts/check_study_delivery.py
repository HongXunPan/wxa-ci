"""公开侧仅做虚构数值矩阵和接线断言，不执行导出器或加密工具。"""
import copy
import hashlib
import json

from ci_contract import ROOT, require, upload_files
from study_delivery import requested, validate_descriptor


def descriptor():
    value = {"schema": 1, "settings": [6, 1, 16, 1, 2, 3, 4],
             "rows": [[case, 0 if case < 8 else 1, strategy] + [0] * 15
                      for case in range(16) for strategy in range(6)]}
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return {"schema": 1, "encoding": "numeric-matrix-v1", "data": raw.decode(),
            "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def changed(value, mutate):
    payload = json.loads(value["data"]); mutate(payload)
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return dict(value, data=raw.decode(), size=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def check_study_delivery():
    value = descriptor()
    require(validate_descriptor(value) is value and not requested("offline", {}) and
            not requested("research", {}) and requested("research", {"WXA_STUDY_REPORT": "true"}), "默认和显式开关不符")
    cases = [
        lambda: requested("offline", {"WXA_STUDY_REPORT": "true"}),
        lambda: requested("research", {"WXA_STUDY_REPORT": True}),
        lambda: requested("research", {"WXA_STUDY_REPORT": "TRUE"}),
        lambda: validate_descriptor(dict(value, sha256="0" * 64)),
        lambda: validate_descriptor(dict(value, size=True)),
        lambda: validate_descriptor(dict(value, extra="synthetic")),
        lambda: validate_descriptor(changed(value, lambda p: p["rows"][0].__setitem__(3, "synthetic"))),
        lambda: validate_descriptor(changed(value, lambda p: p["rows"][0].__setitem__(3, True))),
        lambda: validate_descriptor(changed(value, lambda p: p["rows"].__setitem__(1, p["rows"][0]))),
        lambda: validate_descriptor(changed(value, lambda p: p["rows"].pop())),
        lambda: validate_descriptor(dict(value, data="x" * 8193, size=8193)),
    ]
    for case in cases:
        try:
            case()
        except ValueError:
            continue
        raise ValueError("研究元数据负向场景未拒绝")
    build = (ROOT / "scripts/run_build.py").read_text()
    adapter = (ROOT / "scripts/study_delivery.py").read_text()
    contract = (ROOT / "scripts/ci_contract.py").read_text()
    require("include_study = study_requested(kind)" in build and
            "if include_study:\n        prepare_study(progress, source, private, environment)" in build and
            "manifest.update(research_fields(build, include_study))" in build, "研究元数据必须显式交接")
    require("include_study=False" in contract and "(4 if include_study else 3)" in contract and
            'fields.add("study")' in contract and "validate_descriptor(value[\"study\"])" in contract,
            "默认旧清单不变，不从内容猜测新版")
    require('"scripts/export_conversation_study.py"' in adapter and "stdout=log, stderr=subprocess.STDOUT" in adapter and
            "print(" not in adapter and "passphrase.txt" not in adapter and "identity.age" not in adapter,
            "公开适配器不能输出元数据、访问私钥或改成任意命令")
    require(upload_files("research") == ("research-bundle.zip.age", "envelope.json"), "公开附件白名单不变")
    from run_build import parse_native_stage
    record = b"WXA_CI_STAGE_V1 102\nWXA_CONVERSATION_STUDY_V2 " + json.dumps(value).encode() + b"\nWXA_CI_STAGE_V1 130\n"
    require(len(record) + 2048 < 16 * 1024 and parse_native_stage(record) == 130, "元数据不能遮蔽后续阶段")
    return len(cases) + 3
