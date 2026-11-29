"""纯研究公开外壳的结构与虚构整数检查，不访问私有源码或运行程序。"""
import ast
import copy
import hashlib
import json

from ci_contract import require
from study_only_delivery import REPORT, CIPHER, validate_manifest, validate_matrix, validate_envelope


def _fixture():
    value = {"schema": 1, "settings": [6, 1, 16, 550000, 280000, 480000, 80000],
             "rows": [[c, 0 if c < 24 else 1, s, 6, 6, 6, 0, 0, 0, 1, 0, 1, 2, 0, 1, 2, 123, 456]
                      for c in range(16, 32) for s in range(6)]}
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    source = "a" * 40
    ci = {"repository": "HongXunPan/wxa-ci", "sha": "b" * 40, "run_id": 123, "run_attempt": 1,
          "workflow": ".github/workflows/macos.yml"}
    manifest = {"schema": 1, "delivery": "study-only",
                "source": {"repository": "HongXunPan/wechat-assistant", "sha": source, "ref": "refs/heads/main"},
                "ci": ci, "dataset": {"id": "conversation-challenge-v1", "version": 1, "baseline_source_sha": "a" * 40,
                "fixture_sha256": "c" * 64, "algorithm_sha256": "d" * 64},
                "execution": {"python": "3.9.6", "study_tests": "passed", "app_built": False, "native_tests": False},
                "report": {"name": REPORT, "encoding": "numeric-matrix-v1", "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(), "cases": 16, "strategies": 6, "rows": 96}}
    return raw, manifest, source, ci


def check_study_workflow(steps, upload):
    require(steps[3].get("if") == "${{ inputs.delivery_kind != 'study-only' }}", "纯研究不得进入原生构建")
    step = steps[8]
    require(step.get("if") == "${{ inputs.delivery_kind == 'study-only' }}" and
            step.get("run") == "/usr/bin/python3 scripts/run_study_only.py" and
            step.get("env") == {"WXA_DELIVERY_KIND": "${{ inputs.delivery_kind }}",
            "WXA_FAILURE_DIAGNOSTIC": "${{ inputs.failure_diagnostic }}", "WXA_STUDY_REPORT": "${{ inputs.study_report }}"}
            and not step.get("continue-on-error"), "纯研究入口或输入传递不符")
    package = steps[9]
    require(package.get("if") == "${{ inputs.delivery_kind == 'study-only' }}" and package.get("uses") == upload and
            package.get("with") == {"name": "wxa-delivery-${{ github.run_id }}-${{ github.run_attempt }}",
            "path": ".codex-tmp/study-only-delivery/study-bundle.zip.age\n.codex-tmp/study-only-delivery/study-envelope.json\n",
            "archive": True, "include-hidden-files": True, "if-no-files-found": "error", "retention-days": 1,
            "compression-level": 0} and not package.get("continue-on-error") and "env" not in package,
            "纯研究只能在成功后上传两个固定密文封套成员")


def check_study_only(root):
    raw, manifest, source, ci = _fixture()
    validate_matrix(raw); validate_manifest(manifest, source, ci)
    invalid = []
    for mutate in (lambda x: x.update(delivery="research"), lambda x: x.update(extra="synthetic"),
                   lambda x: x["execution"].update(app_built=True), lambda x: x["execution"].update(native_tests=True),
                   lambda x: x["report"].update(name="synthetic-program.tgz"), lambda x: x["report"].update(rows=True),
                   lambda x: x["dataset"].update(version=True), lambda x: x["ci"].update(run_attempt=True)):
        value = copy.deepcopy(manifest); mutate(value)
        invalid.append(lambda value=value: validate_manifest(value, source, ci))
    for mutate in (lambda x: x.update(body="synthetic"), lambda x: x["rows"].pop(),
                   lambda x: x["rows"].reverse(), lambda x: x["rows"][0].__setitem__(0, 0),
                   lambda x: x["rows"][0].__setitem__(3, True), lambda x: x["settings"].__setitem__(0, True)):
        value = json.loads(raw); mutate(value)
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
        invalid.append(lambda encoded=encoded: validate_matrix(encoded))
    invalid += [lambda: validate_matrix(b"x" * 8193), lambda: validate_matrix(b'{"schema":1,"schema":1}')]
    for call in invalid:
        try:
            call()
        except ValueError:
            continue
        raise ValueError("纯研究通用协议拒绝未生效")
    envelope = {"schema": 1, "delivery": "study-only", "format": "age-v1", "source": manifest["source"], "ci": ci,
                "recipient_sha256": "c" * 64, "cipher": {"name": CIPHER, "size": 1, "sha256": "d" * 64}}
    validate_envelope(envelope, source, ci, "c" * 64)
    coordinator = (root / "scripts/run_study_only.py").read_text()
    ast.parse(coordinator)
    require('context()' in coordinator and 'ci["run_attempt"] == 1' in coordinator and
            'os.environ.get("WXA_STUDY_REPORT") == "false"' in coordinator and
            'not os.environ.get("WXA_SOURCE_READ_TOKEN")' in coordinator and
            'stdout=log, stderr=subprocess.STDOUT' in coordinator and
            coordinator.index('Tests/StudyOnlyDeliveryTests.py') < coordinator.index('WXA_STUDY_TESTS_PASSED') and
            'scripts/run_conversation_challenge.py' in coordinator and
            all(token not in coordinator for token in ('xcodebuild', 'ci-build.sh', 'publish_report(', 'seal_research(')),
            "纯研究不得构建、跳过前置测试或公开数值")
    return len(invalid) + 4
