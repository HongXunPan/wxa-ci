"""必要错误出口的纯内存断言；不读取日志、运行编译或调用网络。"""
from types import SimpleNamespace
from unittest.mock import patch

from ci_contract import require
from native_failure_details import (MAX_LOG, MAX_OUTPUT, PREFIX, emit_native_failure_details,
                                    parse_native_details)

CHILD_ERROR = "RuntimeError: WXA_SYNTHETIC_CHILD_V1 "


def _child_trace(message, location="Tests/sample.py"):
    return (f'Traceback (most recent call last):\n  File "/synthetic/source/{location}", line 8, in main\n'
            + message + "\n").encode("utf-8")


def _child_acceptance_cases():
    count = 0
    for case in range(3):
        for code in [-127, -14, -11, -9, -6, -1, 1, 127, 255]:
            message = f"{CHILD_ERROR}{case} {code} empty -"
            value = parse_native_details(_child_trace(message))
            require(value["available"] and value["errors"][-1] ==
                    {"kind": "python-exception", "file": None, "line": None, "column": None, "message": message},
                    "合成退出值不得丢失正负号或改变既有错误字段")
            count += 1
    cases = [("firstline", "x" * 512, "x" * 512), ("firstline", "合成错误" * 32, "合成错误" * 32),
             ("firstline", "see https://synthetic.invalid/file?q=1 now", "see <URL> now"),
             ("firstline", "-", "-"), ("oversize", "-", "-"), ("nontext", "-", "-"), ("sensitive", "-", "-")]
    for state, detail, expected in cases:
        value = parse_native_details(_child_trace(f"{CHILD_ERROR}0 -6 {state} {detail}"))
        require(value["errors"][-1]["message"] == f"{CHILD_ERROR}0 -6 {state} {expected}",
                "仅允许有界必要首行，URL必须省略，其他分类不能携带内容")
    ordinary = parse_native_details(_child_trace("RuntimeError: synthetic-private"))
    require(ordinary["errors"][-1]["message"] == "RuntimeError", "未标记异常仍只输出原固定类别")
    return count + len(cases) + 1


def _child_rejection_cases():
    values = ["3 -6 empty -", "-1 -6 empty -", "0 0 empty -", "0 -0 empty -", "0 +1 empty -",
              "0 01 empty -", "0 -01 empty -", "0 -128 empty -", "0 256 empty -", "0 1.0 empty -",
              "0 True empty -", "0 -6 unknown -", "0 -6 empty leaked", "0 -6 firstline ",
              "0 -6 firstline   ", "0 -6 firstline " + "x" * 513, "0 -6 firstline " + "合" * 171,
              "0 -6 firstline token=synthetic-private", "0 -6 firstline Authorization: Bearer synthetic",
              "0 -6 firstline bad\x00line"]
    invalid = [_child_trace(CHILD_ERROR + value) for value in values]
    message = CHILD_ERROR + "0 -6 empty -"
    invalid += [message.encode() + b"\n", _child_trace(message, "scripts/sample.py"),
                _child_trace("RuntimeError: synthetic-private") + message.encode() + b"\n",
                _child_trace("Traceback (most recent call last):\n" + message),
                _child_trace(CHILD_ERROR + "0 -6 firstline " + '"' * 512) * 8]
    for raw in invalid:
        try:
            parse_native_details(raw)
        except (ValueError, UnicodeError):
            continue
        raise ValueError("合成退出消息的范围、上下文或容量拒绝未生效")
    return len(invalid)


def _parsing_cases():
    import json
    compile_error = b"/synthetic/source/Tests/sample.c:12:3: error: unknown type name 'sample'\n"
    value = parse_native_details(compile_error)
    require(value["available"] and value["last_case"] is None and value["errors"][0] ==
            {"kind": "compiler-error", "file": "Tests/sample.c", "line": 12, "column": 3,
             "message": "unknown type name 'sample'"}, "编译错误投影或未记录编号不符")
    assertion = b"Assertion failed: (value == 1), function exercise, file Tests/sample.c, line 15.\n"
    value = parse_native_details(b"WXA_NATIVE_CASE_V1 214 0\nWXA_NATIVE_CASE_V1 214 23\n" + assertion)
    require(value["last_case"] == 23 and value["errors"][0]["kind"] == "c-assertion" and
            "failed_case" not in value, "最近用例编号不能伪装成已证实的失败点")
    python = b'  File "/synthetic/source/Tests/sample.py", line 8, in main\nAssertionError: synthetic-private\n'
    value = parse_native_details(python)
    require([row["kind"] for row in value["errors"]] == ["python-location", "python-exception"] and
            "synthetic-private" not in json.dumps(value), "Python只允许位置及固定类别")
    value = parse_native_details(b"ordinary-private-noise\n")
    require(not value["available"] and value["errors"] == [], "未知格式不能回退原始日志")
    value = parse_native_details(b"Tests/sample.c:1: error: see https://synthetic.invalid/download?value=1\n")
    require("https://" not in json.dumps(value), "必要错误不能包含临时下载地址")
    invalid = [None, b"x" * (MAX_LOG + 1), b"\xff", compile_error * 17,
        b"WXA_NATIVE_CASE_V1 214 24\n", b"WXA_NATIVE_CASE_V1 214 -1\n",
        b"WXA_NATIVE_CASE_V1 214 1 extra\n", b"WXA_NATIVE_CASE_V1 213 1\n",
        b"../outside.c:1: error: synthetic\n", b"Tests/sample.c:1: error: token=synthetic-private\n",
        b"Tests/sample.c:1: error: " + b"x" * 1025 + b"\n",
        (b"Tests/sample.c:1: error: " + b"x" * 1000 + b"\n") * 16]
    for raw in invalid:
        try:
            parse_native_details(raw)
        except (ValueError, UnicodeError):
            continue
        raise ValueError("必要错误输入拒绝未生效")
    return 5 + len(invalid)


def _emission_cases():
    import json
    progress = SimpleNamespace(stage=214, exit_code=1)
    sample = b"Tests/sample.c:1: error: synthetic\n"
    with patch("native_failure_details._read_fixed_log", return_value=sample) as read, \
            patch("native_failure_details.print") as output:
        emit_native_failure_details(progress, "research", True, "synthetic-fixed-log")
        read.assert_called_once_with("synthetic-fixed-log")
        output.assert_called_once()
        line = output.call_args.args[0]
        require(line.startswith(PREFIX) and len((line + "\n").encode("ascii")) <= MAX_OUTPUT and
                json.loads(line[len(PREFIX):])["available"], "必要错误单次有界输出不符")
    rejected = [(214, 1, "offline", True), (213, 1, "research", True), (214, 0, "research", True),
                (214, True, "research", True), (True, 1, "research", True), (214, 1, "research", False),
                (214, 1, "research", 1)]
    for stage, code, kind, enabled in rejected:
        with patch("native_failure_details._read_fixed_log") as read, patch("native_failure_details.print") as output:
            emit_native_failure_details(SimpleNamespace(stage=stage, exit_code=code), kind, enabled, "synthetic")
            require(not read.called and not output.called, "默认、未知及未批准阶段不能开启新出口")
    with patch("native_failure_details._read_fixed_log", side_effect=RuntimeError("synthetic-private")), \
            patch("native_failure_details.print") as output:
        emit_native_failure_details(progress, "research", True, "synthetic")
        text = output.call_args.args[0]
        require(json.loads(text[len(PREFIX):])["reason"] == "unavailable" and
                "synthetic-private" not in text, "读取异常不能泄漏或覆盖原失败")
    with patch("native_failure_details._read_fixed_log", return_value=sample), \
            patch("native_failure_details.print", side_effect=OSError("synthetic-private")):
        emit_native_failure_details(progress, "research", True, "synthetic")
    return 3 + len(rejected)


def _wiring(root):
    build = (root / "scripts/run_build.py").read_text()
    module = (root / "scripts/native_failure_details.py").read_text()
    call = 'emit_native_failure_details(progress, kind, diagnostic, private / "build.log")'
    require(build.count(call) == 1 and call + "\n        collect_failure(" in build and
            build.index(call) < build.index("    progress.enter(4)"), "必要错误只能接到原生失败分支")
    require('stdout=log, stderr=subprocess.STDOUT' in build and
            'raise SystemExit("构建或交付未完成；不上传原始日志，不自动重跑。") from None' in build,
            "新出口不能更改原重定向、失败或停止行为")
    require("os.O_NOFOLLOW | os.O_NONBLOCK" in module and "stream.read(MAX_LOG + 1)" in module and
            "before.st_mtime_ns" in module and "stat.S_IMODE(before.st_mode) == 0o600" in module and
            module.count("print(") == 1 and "subprocess" not in module,
            "固定日志读取及唯一输出必须有界，不执行外部工具")
    return 3


def _stage102_cases():
    import json
    raw = (b'Traceback (most recent call last):\n'
           b'  File "/synthetic/source/Tests/ConversationStudyTests.py", line 77, in test_sample\n'
           b'  File "/synthetic/source/scripts/sample.py", line 22, in require\n'
           b'AssertionError: synthetic-private-message\n')
    value = parse_native_details(raw, 102)
    require(value["stage"] == 102 and value["available"] and value["last_case"] is None and
            [item["kind"] for item in value["errors"]] ==
            ["python-location", "python-location", "python-exception"] and
            "synthetic-private-message" not in json.dumps(value), "阶段102只允许项目位置和固定类别")
    noise = (b'/synthetic/source/Tests/sample.c:1: error: ordinary\n'
             b'  File "/synthetic/library/unittest/case.py", line 3, in main\n')
    require(not parse_native_details(noise, 102)["available"], "阶段102不投影编译错误或标准库位置")
    invalid = [(raw, True), (raw, 103), (raw, "102"),
               (b"WXA_NATIVE_CASE_V1 214 1\n", 102),
               (_child_trace(CHILD_ERROR + "0 -6 firstline synthetic"), 102)]
    for data, stage in invalid:
        try:
            parse_native_details(data, stage)
        except ValueError:
            continue
        raise ValueError("阶段102不能扩展用例编号、阶段类型或子进程错误出口")
    progress = SimpleNamespace(stage=102, exit_code=1)
    with patch("native_failure_details._read_fixed_log", return_value=raw) as read, \
            patch("native_failure_details.print") as output:
        emit_native_failure_details(progress, "research", True, "synthetic-fixed-log")
        read.assert_called_once_with("synthetic-fixed-log")
        output.assert_called_once()
        require(json.loads(output.call_args.args[0][len(PREFIX):])["stage"] == 102, "输出阶段不能伪造为214")
    with patch("native_failure_details._read_fixed_log", side_effect=OSError("synthetic-private")), \
            patch("native_failure_details.print") as output:
        emit_native_failure_details(progress, "research", True, "synthetic-fixed-log")
        require(json.loads(output.call_args.args[0][len(PREFIX):])["reason"] == "unavailable" and
                "synthetic-private" not in output.call_args.args[0], "阶段102读取失败仍须固定分类")
    rejected = [(102, 1, "offline", True), (102, 0, "research", True),
                (102, True, "research", True), (102, 1, "research", False)]
    for stage, code, kind, enabled in rejected:
        with patch("native_failure_details._read_fixed_log") as read, patch("native_failure_details.print") as output:
            emit_native_failure_details(SimpleNamespace(stage=stage, exit_code=code), kind, enabled, "synthetic")
            require(not read.called and not output.called, "阶段102不能绕过档位、开关或失败门禁")
    return 4 + len(invalid) + len(rejected)


def _stage115_cases():
    import json
    compiler = b"/synthetic/source/Tests/sample.c:12:3: error: unknown type name 'sample'\n"
    assertion = b"Assertion failed: (value == 1), function exercise, file Tests/sample.c, line 15.\n"
    python = b'  File "/synthetic/source/Tests/sample.py", line 8, in main\nValueError: synthetic-private\n'
    value = parse_native_details(compiler + assertion + python, 115)
    require(value["stage"] == 115 and value["available"] and value["last_case"] is None and
            [item["kind"] for item in value["errors"]] == ["compiler-error", "c-assertion"] and
            value["errors"][0]["file"] == "Tests/sample.c" and value["errors"][0]["line"] == 12 and
            "synthetic-private" not in json.dumps(value), "阶段115只能保留已有编译错误和C断言")
    require(not parse_native_details(python + b"Process completed with exit code 1.\n", 115)["available"],
            "通用退出码或Python位置不能冒充阶段115具体首因")
    url = parse_native_details(b"Tests/sample.c:1: error: see https://synthetic.invalid/download?q=1\n", 115)
    require("https://" not in json.dumps(url), "阶段115仍须省略URL")
    invalid = [b"WXA_NATIVE_CASE_V1 214 1\n", _child_trace(CHILD_ERROR + "0 -6 empty -"),
               b"Tests/sample.c:1: error: token=synthetic-private\n", b"\xff", compiler * 17,
               b"x" * (MAX_LOG + 1)]
    for raw in invalid:
        try:
            parse_native_details(raw, 115)
        except (ValueError, UnicodeError):
            continue
        raise ValueError("阶段115不能扩大用例、子进程、敏感内容或容量出口")
    for kind in ("offline", "research"):
        for enabled in (False, True):
            with patch("native_failure_details._read_fixed_log", return_value=compiler) as read, \
                    patch("native_failure_details.print") as output:
                emit_native_failure_details(SimpleNamespace(stage=115, exit_code=1), kind, enabled, "synthetic")
                read.assert_called_once_with("synthetic")
                output.assert_called_once()
                line = output.call_args.args[0]
                require(line.startswith(PREFIX) and len((line + "\n").encode("ascii")) <= MAX_OUTPUT and
                        json.loads(line[len(PREFIX):])["stage"] == 115,
                        "阶段115两档失败只复用一次有界出口，不依赖研究诊断开关")
    rejected = [(115, 0, "offline", False), (115, True, "offline", False),
                (True, 1, "offline", False), ("115", 1, "offline", False),
                (115, 1, "study-only", True), (115, 1, "unknown", True),
                (115, 1, "offline", 1), (115, 1, "research", None), (116, 1, "offline", False)]
    for stage, code, kind, enabled in rejected:
        with patch("native_failure_details._read_fixed_log") as read, patch("native_failure_details.print") as output:
            emit_native_failure_details(SimpleNamespace(stage=stage, exit_code=code), kind, enabled, "synthetic")
            require(not read.called and not output.called, "阶段115不能扩大档位、成功路径或参数类型")
    for sample, reason in ((b"ordinary-private-noise\n", "no_match"), (None, "unavailable")):
        with patch("native_failure_details._read_fixed_log", return_value=sample), \
                patch("native_failure_details.print") as output:
            emit_native_failure_details(SimpleNamespace(stage=115, exit_code=1), "offline", False, "synthetic")
            value = json.loads(output.call_args.args[0][len(PREFIX):])
            require(not value["available"] and value["errors"] == [] and value["reason"] == reason,
                    "阶段115缺少信息必须明确不可用，不能回退日志或伪造首因")
    return 3 + len(invalid) + 4 + len(rejected) + 2


def check_native_failure_details(root):
    sample = b'  File "/synthetic/source/Tests/sample.py", line 8, in main\nValueError: synthetic-private\n'
    with patch("native_failure_details._read_fixed_log", return_value=sample), \
            patch("native_failure_details.print") as output:
        emit_native_failure_details(SimpleNamespace(stage=102, exit_code=1), "study-only", True, "synthetic")
        require(output.call_count == 1, "纯研究仅可复用阶段102必要错误")
    for stage, code, enabled in ((214, 1, True), (102, 0, True), (102, 1, False)):
        with patch("native_failure_details._read_fixed_log") as read, patch("native_failure_details.print") as output:
            emit_native_failure_details(SimpleNamespace(stage=stage, exit_code=code), "study-only", enabled, "synthetic")
            require(not read.called and not output.called, "纯研究不能借用原生阶段或绕过失败开关")
    return (_parsing_cases() + _emission_cases() + _wiring(root) + _child_acceptance_cases() +
            _child_rejection_cases() + _stage102_cases() + _stage115_cases() + 4)
