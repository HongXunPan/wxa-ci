"""同一受控工作流的纯研究路由；不调用原生构建，不交付程序。"""
import os
import subprocess

from ci_contract import ROOT, SOURCE_REPOSITORY, context, require
from research_encryption import configured_recipient, prepare_tools
from run_build import BuildProgress, tool_preparation_failure
from native_failure_details import emit_native_failure_details
from study_only_delivery import seal


def main(progress):
    os.umask(0o077)
    _, ci = context()
    require(os.environ.get("WXA_DELIVERY_KIND") == "study-only" and
            os.environ.get("WXA_STUDY_REPORT") == "false" and
            os.environ.get("WXA_FAILURE_DIAGNOSTIC") in ("true", "false") and ci["run_attempt"] == 1 and
            not os.environ.get("WXA_SOURCE_READ_TOKEN"), "纯研究档位或执行输入不符")
    recipient = configured_recipient()
    source = ROOT / ".codex-tmp/source"
    require(source.is_dir() and not source.is_symlink(), "纯研究源码目录不符")
    private = ROOT / ".codex-tmp" / ("study-" + str(ci["run_id"]) + "-1")
    private.mkdir(mode=0o700)
    build = source / "build"; build.mkdir(mode=0o700)
    report = build / "ci-private-summary.md"; report.touch(mode=0o600)
    environment = dict(os.environ, WXA_SOURCE_REPOSITORY=SOURCE_REPOSITORY,
                       WXA_SOURCE_REF="refs/heads/main", WXA_PRIVATE_REPORT=str(report))
    progress.study_log = private / "study.log"
    with progress.study_log.open("xb") as log:
        progress.run(2, ["/usr/bin/python3", "scripts/check_static.py"], cwd=source, env=environment,
                     stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, timeout=30)
        progress.enter(8)
        tools = prepare_tools(private / "tools")
        commands = [
            ["/usr/bin/python3", "Tests/ConversationStudyTests.py"],
            ["/usr/bin/python3", "Tests/StudyDeliveryTests.py"],
            ["/usr/bin/python3", "Tests/StudyOnlyDeliveryTests.py", "--age-tool-directory", str(tools)],
        ]
        for command in commands:
            progress.run(102, command, cwd=source, env=environment, stdin=subprocess.DEVNULL,
                         stdout=log, stderr=subprocess.STDOUT, timeout=120)
        environment["WXA_STUDY_TESTS_PASSED"] = "true"
        progress.run(102, ["/usr/bin/python3", "scripts/run_conversation_challenge.py"], cwd=source,
                     env=environment, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, timeout=120)
    progress.enter(6)
    delivery = ROOT / ".codex-tmp/study-only-delivery"; delivery.mkdir(mode=0o700)
    seal(build / "study-only", delivery, tools, recipient)
    print("纯研究检查与加密数值交付完成；未构建应用、未发布评分或原始日志。")


if __name__ == "__main__":
    progress = BuildProgress()
    try:
        main(progress)
    except Exception as error:
        emit_native_failure_details(progress, "study-only", os.environ.get("WXA_FAILURE_DIAGNOSTIC") == "true",
                                    getattr(progress, "study_log", None))
        print(progress.failure_frame(), flush=True)
        detail = tool_preparation_failure(progress, error)
        if detail is not None:
            print(detail, flush=True)
        raise SystemExit("纯研究未完成；不上传原始日志、不自动重试或重跑。") from None
