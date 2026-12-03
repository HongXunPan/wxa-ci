"""失败诊断的纯内存开关及停止行为断言；不运行工具或读取日志。"""
import ast
import json
import os
import stat
from types import SimpleNamespace
from unittest.mock import patch

import failure_diagnostic
from ci_contract import ROOT, require
from failure_diagnostic import (CIPHER, ENVELOPE, MAX_CIPHER, MAX_PLAIN, collect_failure,
                                diagnostic_requested, encode_log, stage_spec)


def check_diagnostic_uploads(steps, upload):
    for index, kind, cipher in ((5, "xctest", CIPHER), (7, "research_crypto", "research-tests.json.age"),
                               (10, "native_build", "build.log.age")):
        step = steps[index]
        condition = ("${{ failure() && steps.build.outcome == 'failure' && inputs.delivery_kind == 'research' && "
            "inputs.failure_diagnostic && steps.build.outputs.diagnostic_ready == 'true' && "
            "steps.build.outputs.diagnostic_kind == '" + kind + "' }}")
        require(step["uses"] == upload and step.get("if") == condition and step["with"] == {
            "name": "wxa-failure-diagnostic-${{ github.run_id }}-${{ github.run_attempt }}",
            "path": ".codex-tmp/failure-diagnostic/" + cipher + "\n.codex-tmp/failure-diagnostic/" + ENVELOPE + "\n",
            "archive": True, "include-hidden-files": True, "if-no-files-found": "error",
            "retention-days": 1, "compression-level": 0} and not step.get("continue-on-error") and "env" not in step,
            "诊断上传必须互斥且严格两成员，不得放行失败构建或上传明文")


def stage115_cases():
    from run_build import BuildProgress

    data = b"synthetic-native-output\xff\x00\x1b[0m"
    require(encode_log(data, 115) == data and stage_spec(115) ==
            ("native-build-failure-v1", "build.log.age", "native_build"),
            "阶段115必须原字节保全，不能依赖UTF8或明文摘要")
    for raw in (b"", b"x" * (MAX_PLAIN + 1)):
        try:
            encode_log(raw, 115)
        except ValueError:
            continue
        raise ValueError("阶段115不能放宽原明文容量")
    cases = ((False, 115, 1, None), (True, 115, 0, None), (True, 115, 1, None),
             (True, 115, -6, None), (True, 115, 1, ValueError("synthetic-private")))
    for enabled, stage, code, error in cases:
        progress = BuildProgress()
        progress.stage, progress.exit_code = stage, code
        original = progress.failure_frame()
        with patch.object(failure_diagnostic, "publish_failure", side_effect=error) as publish:
            result = collect_failure(progress, enabled, "synthetic-source", "synthetic-private", "synthetic-recipient")
            expected = enabled and code != 0
            require(publish.call_count == int(expected) and result == (expected and error is None),
                    "阶段115只能显式失败后单次收集，不能重试")
        require(progress.failure_frame() == original, "阶段115诊断不得覆盖原失败")
    private = ROOT / ".codex-tmp/ci-123-1"
    fields = dict(st_mode=stat.S_IFREG | 0o600, st_uid=os.geteuid(), st_nlink=1, st_size=len(data),
                  st_dev=1, st_ino=2, st_mtime_ns=3, st_ctime_ns=4)
    for mode in range(7):
        before, after = SimpleNamespace(**fields), SimpleNamespace(**fields)
        if mode == 1: before.st_mode = stat.S_IFREG | 0o644
        if mode == 2: before.st_size = MAX_PLAIN + 1
        if mode == 3: after.st_ino += 1
        if mode == 4: before.st_nlink = 2
        if mode == 5: before.st_uid += 1
        if mode == 6: after.st_ctime_ns += 1
        with patch("pathlib.Path.is_symlink", return_value=False), \
                patch.object(failure_diagnostic.os, "open", return_value=31) as opened, \
                patch.object(failure_diagnostic.os, "fdopen") as wrapped, \
                patch.object(failure_diagnostic.os, "fstat", side_effect=[before, after]):
            stream = wrapped.return_value.__enter__.return_value
            stream.fileno.return_value = 31
            stream.read.return_value = data
            try:
                value = failure_diagnostic.read_test_log(ROOT / ".codex-tmp/source", private, 115)
            except ValueError:
                require(mode != 0, "合法固定日志被拒绝")
            else:
                require(mode == 0 and value == data, "阶段115文件门禁被放宽")
            opened.assert_called_once_with(str(private / "build.log"),
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            if mode == 0: stream.read.assert_called_once_with(MAX_PLAIN + 1)
    return 3 + len(cases) + 7


def check_failure_diagnostic():
    from run_build import BuildProgress

    with patch.dict(os.environ, {}, clear=True):
        require(not diagnostic_requested("offline") and not diagnostic_requested("research"), "诊断必须默认关闭")
    with patch.dict(os.environ, {"WXA_FAILURE_DIAGNOSTIC": "true"}, clear=True):
        require(diagnostic_requested("research"), "研究诊断显式开关失效")
        try:
            diagnostic_requested("offline")
        except ValueError:
            pass
        else:
            raise ValueError("离线档位不应启用失败诊断")
    for value in ("1", "TRUE", "", "synthetic-private"):
        with patch.dict(os.environ, {"WXA_FAILURE_DIAGNOSTIC": value}, clear=True):
            try:
                diagnostic_requested("research")
            except ValueError:
                continue
            raise ValueError("未知诊断开关未拒绝")
    for enabled, stage, code, error in ((False, 130, 120, None), (True, 203, 1, None),
            (True, 130, 0, None), (True, 130, 120, None), (True, 130, 120, ValueError("synthetic-private")),
            (False, 9, 1, None), (True, 9, 0, None), (True, 9, 1, None), (True, 9, 1, ValueError("synthetic-private"))):
        progress = BuildProgress()
        progress.stage, progress.exit_code = stage, code
        original = progress.failure_frame()
        with patch.object(failure_diagnostic, "publish_failure", side_effect=error) as publish:
            result = collect_failure(progress, enabled, "synthetic-source", "synthetic-private", "synthetic-recipient")
            expected = enabled and stage in (130, 9) and code != 0
            require(publish.call_count == int(expected) and result == (expected and error is None), "诊断路径越界或发生重试")
            if expected:
                publish.assert_called_once_with("synthetic-source", "synthetic-private", "synthetic-recipient", code, stage)
        require(progress.failure_frame() == original, "诊断不能覆盖原构建失败")
    data = b"synthetic-private\n"
    require(encode_log(data, 130) == data, "旧阶段日志格式不得改变")
    payload = json.loads(encode_log(data, 9))
    require(payload == {"schema": 1, "roots": {"ci": str(ROOT), "source": str(ROOT / ".codex-tmp/source")},
            "log": data.decode()} and stage_spec(9) == ("research-crypto-failure-v1", "research-tests.json.age", "research_crypto"),
            "固定来源头只能在密文输入中，阶段及文件名须绑定")
    for action in (lambda: stage_spec(True), lambda: stage_spec(8), lambda: encode_log(b"\xff\n", 9),
                   lambda: encode_log(b"", 9), lambda: encode_log(b"x" * MAX_PLAIN, 9)):
        try:
            action()
        except ValueError:
            continue
        raise ValueError("未知阶段、无效输入或编码后超限未拒绝")
    text = (ROOT / "scripts/failure_diagnostic.py").read_text()
    tree = ast.parse(text)
    strings = {node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    require(not any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print"
                    for node in ast.walk(tree)) and "passphrase.txt" not in strings and "identity.age" not in strings,
            "公开诊断不得打印原文或读取私钥材料")
    require('source / "build/test.log"' in text and 'private / "research-tests.log"' in text and
            'private / "build.log"' in text and
            'prepare_tools(private / "failure-age-tools") if stage in (130, 115) else private / "age-tools"' in text and
            'input=data' in text and 'diagnostic_ready=true\\n' in text and 'if not complete:' in text and
            'os.O_NOFOLLOW' in text and 'st_mtime_ns' in strings and 'st_atime_ns' not in strings and
            MAX_PLAIN == 8 * 1024 * 1024 and MAX_CIPHER == MAX_PLAIN + 64 * 1024 and
            (CIPHER, ENVELOPE) == ("xctest.log.age", "diagnostic-envelope.json"), "诊断范围、预算或清理不符")
    build = (ROOT / "scripts/run_build.py").read_text()
    require('diagnostic = diagnostic_requested(kind)' in build and
            build.count('collect_failure(progress, diagnostic, source, private, recipient)') == 2 and
            'timeout=180' in build and 'raise' in build,
            "诊断结束后必须继续抛出原始构建失败")
    return 24 + stage115_cases()
